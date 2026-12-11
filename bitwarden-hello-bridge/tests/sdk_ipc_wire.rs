use std::{
    collections::HashMap,
    io::{Read, Write},
    process::{ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex as StdMutex},
    thread,
    time::Duration,
};

use bitwarden_hello_bridge::sdk_ipc::{
    BiometricsStatus, GetBiometricsStatusRequest, UserId, WireIpcPayload,
    FORWARDED_IPC_MESSAGE_TYPE, IPC_MESSAGE_TYPE,
};
use bitwarden_ipc::{
    discover::DiscoverRequest, CommunicationBackend, CommunicationBackendReceiver, Endpoint,
    ErrorKind, InMemorySessionRepository, IncomingMessage, IpcClient, IpcClientExt, IpcClientImpl,
    IpcErrorKind, NoiseCryptoProvider, OutgoingMessage, Source,
};
use bitwarden_threading::cancellation_token::CancellationToken;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, Mutex};

#[derive(Debug)]
struct TestTransportError(ErrorKind);

impl IpcErrorKind for TestTransportError {
    fn kind(&self) -> ErrorKind {
        self.0
    }
}

#[derive(Clone)]
struct ChildPipeBackend {
    stdin: Arc<StdMutex<Option<ChildStdin>>>,
    incoming_tx: broadcast::Sender<IncomingMessage>,
}

struct ChildPipeReceiver(Mutex<broadcast::Receiver<IncomingMessage>>);

impl CommunicationBackendReceiver for ChildPipeReceiver {
    type ReceiveError = TestTransportError;

    async fn receive(&self) -> Result<IncomingMessage, Self::ReceiveError> {
        let mut rx = self.0.lock().await;
        match rx.recv().await {
            Ok(message) => Ok(message),
            Err(broadcast::error::RecvError::Lagged(_)) => {
                Err(TestTransportError(ErrorKind::Other))
            }
            Err(broadcast::error::RecvError::Closed) => Err(TestTransportError(ErrorKind::Fatal)),
        }
    }
}

impl CommunicationBackend for ChildPipeBackend {
    type SendError = TestTransportError;
    type Receiver = ChildPipeReceiver;

    async fn send(&self, message: OutgoingMessage) -> Result<(), Self::SendError> {
        let mut guard = self.stdin.lock().unwrap();
        let Some(stdin) = guard.as_mut() else {
            return Err(TestTransportError(ErrorKind::Fatal));
        };
        write_frame(
            stdin,
            &json!({
                "type": IPC_MESSAGE_TYPE,
                "message": WireIpcPayload {
                    destination: message.destination,
                    payload: message.payload,
                    topic: message.topic,
                }
            }),
        );
        Ok(())
    }

    async fn subscribe(&self) -> Self::Receiver {
        ChildPipeReceiver(Mutex::new(self.incoming_tx.subscribe()))
    }
}

#[tokio::test]
async fn sdk_ipc_discover_and_biometrics_status_round_trip() {
    let executable = env!("CARGO_BIN_EXE_bitwarden-hello-bridge");
    let mut child = Command::new(executable)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();

    let connected = read_frame(&mut stdout).unwrap();
    assert_eq!(connected["command"], "connected");

    let (incoming_tx, _) = broadcast::channel(64);
    let reader_tx = incoming_tx.clone();
    let reader_thread = thread::spawn(move || {
        while let Some(frame) = read_frame(&mut stdout) {
            let kind = frame.get("type").and_then(Value::as_str);
            if kind != Some(IPC_MESSAGE_TYPE) && kind != Some(FORWARDED_IPC_MESSAGE_TYPE) {
                continue;
            }
            let payload: WireIpcPayload =
                serde_json::from_value(frame["message"].clone()).unwrap();
            let source: Source = if kind == Some(FORWARDED_IPC_MESSAGE_TYPE) {
                serde_json::from_value(frame["originalSource"].clone()).unwrap()
            } else {
                Source::DesktopMain
            };
            let _ = reader_tx.send(IncomingMessage {
                payload: payload.payload,
                destination: payload.destination,
                source,
                topic: payload.topic,
            });
        }
    });

    let stdin_slot = Arc::new(StdMutex::new(Some(stdin)));
    let backend = ChildPipeBackend {
        stdin: Arc::clone(&stdin_slot),
        incoming_tx,
    };

    let browser_client = IpcClientImpl::new(
        NoiseCryptoProvider::new(),
        backend,
        InMemorySessionRepository::new(HashMap::new()),
    );
    let cancel = CancellationToken::new();
    browser_client.start(Some(cancel.clone())).await.unwrap();

    // 1. Discover DesktopRenderer (exact handshake Browser's DesktopIpcTransport performs on connect)
    let renderer_discover = tokio::time::timeout(
        Duration::from_secs(5),
        browser_client.request(DiscoverRequest, Endpoint::DesktopRenderer, None),
    )
    .await
    .expect("DesktopRenderer discover timed out")
    .expect("DesktopRenderer discover failed");
    assert!(!renderer_discover.version.is_empty());

    // 2. Discover DesktopMain as well
    let main_discover = tokio::time::timeout(
        Duration::from_secs(5),
        browser_client.request(DiscoverRequest, Endpoint::DesktopMain, None),
    )
    .await
    .expect("DesktopMain discover timed out")
    .expect("DesktopMain discover failed");
    assert!(!main_discover.version.is_empty());

    // 3. Query biometrics status for a non-enrolled user over the Noise-encrypted SDK IPC channel
    let unknown_user: UserId = "12345678-1234-1234-1234-123456789abc".parse().unwrap();
    let status = tokio::time::timeout(
        Duration::from_secs(5),
        browser_client.request(
            GetBiometricsStatusRequest {
                user_id: unknown_user,
            },
            Endpoint::DesktopRenderer,
            None,
        ),
    )
    .await
    .expect("GetBiometricsStatus timed out")
    .expect("GetBiometricsStatus failed");
    assert_eq!(status, BiometricsStatus::NotEnabled);

    // Cleanly close stdin so the child bridge exits with success
    cancel.cancel();
    stdin_slot.lock().unwrap().take();
    reader_thread.join().unwrap();
    assert!(child.wait().unwrap().success());
}

fn write_frame<T: Serialize>(input: &mut ChildStdin, value: &T) {
    let payload = serde_json::to_vec(value).unwrap();
    input
        .write_all(&(payload.len() as u32).to_ne_bytes())
        .unwrap();
    input.write_all(&payload).unwrap();
    input.flush().unwrap();
}

fn read_frame(output: &mut ChildStdout) -> Option<Value> {
    let mut length = [0_u8; 4];
    if output.read_exact(&mut length).is_err() {
        return None;
    }
    let mut payload = vec![0_u8; u32::from_ne_bytes(length) as usize];
    output.read_exact(&mut payload).unwrap();
    Some(serde_json::from_slice(&payload).unwrap())
}
