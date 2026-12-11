use std::{collections::HashMap, fmt, str::FromStr, sync::Arc};

use anyhow::{bail, Context, Result};
use biometric::{BiometricLockSystem, BiometricTrait};
use bitwarden_crypto::{BitwardenLegacyKeyBytes, SymmetricCryptoKey};
use bitwarden_ipc::{
    discover::{DiscoverHandler, DiscoverResponse},
    CommunicationBackend, CommunicationBackendReceiver, Endpoint, ErrorKind, HostId,
    InMemorySessionRepository, IncomingMessage, IpcClient, IpcClientExt, IpcClientImpl,
    IpcErrorKind, NoiseCryptoProvider, NoiseCryptoProviderState, OutgoingMessage, RpcHandler,
    RpcRequest, Source,
};
use bitwarden_threading::cancellation_token::CancellationToken;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{broadcast, Mutex};

use crate::native_messaging::NativeMessagingWriter;

pub const IPC_MESSAGE_TYPE: &str = "bitwarden-ipc-message";
pub const FORWARDED_IPC_MESSAGE_TYPE: &str = "forwarded-bitwarden-ipc-message";

const CHANNEL_CAPACITY: usize = 64;
const BROWSER_CLIENT_ID: i32 = 1;
const DISCOVER_VERSION: &str = "2026.11.1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireIpcPayload {
    pub destination: Endpoint,
    pub payload: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingIpcEnvelope {
    #[serde(rename = "type")]
    pub kind: String,
    pub message: WireIpcPayload,
}

#[derive(Debug, Serialize)]
struct OutgoingIpcEnvelope {
    #[serde(rename = "type")]
    kind: &'static str,
    message: WireIpcPayload,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OutgoingForwardedIpcEnvelope {
    #[serde(rename = "type")]
    kind: &'static str,
    message: WireIpcPayload,
    original_source: Source,
}

/// Mirror of `bitwarden_core::UserId` (`uuid_newtype!(pub UserId)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct UserId(pub uuid::Uuid);

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for UserId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        uuid::Uuid::from_str(s).map(Self)
    }
}

/// Mirror of `bitwarden-shared-unlock`'s WASM biometrics IPC status enum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BiometricsStatus {
    Available,
    UnlockNeeded,
    HardwareUnavailable,
    NotEnabled,
}

/// Mirror of `bitwarden-shared-unlock`'s `GetBiometricsStatus` RPC request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetBiometricsStatusRequest {
    pub user_id: UserId,
}

impl RpcRequest for GetBiometricsStatusRequest {
    type Response = BiometricsStatus;

    const NAME: &str = "GetBiometricsStatus";
}

/// Mirror of `bitwarden-shared-unlock`'s `UnlockBiometrics` RPC request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockBiometricsRequest {
    pub user_id: UserId,
}

/// Mirror of `bitwarden-shared-unlock`'s `UnlockBiometrics` RPC response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockBiometricsResponse {
    pub user_key: Option<SymmetricCryptoKey>,
}

impl RpcRequest for UnlockBiometricsRequest {
    type Response = UnlockBiometricsResponse;

    const NAME: &str = "UnlockBiometrics";
}

/// Mirror of `bitwarden-shared-unlock`'s `AuthenticateBiometrics` RPC request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticateBiometricsRequest;

impl RpcRequest for AuthenticateBiometricsRequest {
    type Response = bool;

    const NAME: &str = "AuthenticateBiometrics";
}

#[derive(Debug)]
struct TransportError {
    kind: ErrorKind,
    detail: String,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl IpcErrorKind for TransportError {
    fn kind(&self) -> ErrorKind {
        self.kind
    }
}

#[derive(Clone)]
struct NativeMessagingBackend {
    writer: NativeMessagingWriter,
    forwarded_source: Option<Source>,
    incoming_tx: broadcast::Sender<IncomingMessage>,
}

impl NativeMessagingBackend {
    fn new(writer: NativeMessagingWriter, forwarded_source: Option<Source>) -> Self {
        let (incoming_tx, _) = broadcast::channel(CHANNEL_CAPACITY);
        Self {
            writer,
            forwarded_source,
            incoming_tx,
        }
    }

    fn push_incoming(&self, message: IncomingMessage) {
        let _ = self.incoming_tx.send(message);
    }
}

struct NativeMessagingReceiver {
    receiver: Mutex<broadcast::Receiver<IncomingMessage>>,
}

impl CommunicationBackendReceiver for NativeMessagingReceiver {
    type ReceiveError = TransportError;

    async fn receive(&self) -> Result<IncomingMessage, Self::ReceiveError> {
        let mut receiver = self.receiver.lock().await;
        match receiver.recv().await {
            Ok(message) => Ok(message),
            Err(broadcast::error::RecvError::Lagged(skipped)) => Err(TransportError {
                kind: ErrorKind::Other,
                detail: format!("IPC receiver lagged by {skipped} messages"),
            }),
            Err(broadcast::error::RecvError::Closed) => Err(TransportError {
                kind: ErrorKind::Fatal,
                detail: "IPC incoming channel closed".to_owned(),
            }),
        }
    }
}

impl CommunicationBackend for NativeMessagingBackend {
    type SendError = TransportError;
    type Receiver = NativeMessagingReceiver;

    async fn send(&self, message: OutgoingMessage) -> Result<(), Self::SendError> {
        let payload = WireIpcPayload {
            destination: message.destination,
            payload: message.payload,
            topic: message.topic,
        };

        let result = match &self.forwarded_source {
            Some(original_source) => self.writer.write(&OutgoingForwardedIpcEnvelope {
                kind: FORWARDED_IPC_MESSAGE_TYPE,
                message: payload,
                original_source: original_source.clone(),
            }),
            None => self.writer.write(&OutgoingIpcEnvelope {
                kind: IPC_MESSAGE_TYPE,
                message: payload,
            }),
        };

        result.map_err(|error| TransportError {
            kind: ErrorKind::Fatal,
            detail: format!("{error:#}"),
        })
    }

    async fn subscribe(&self) -> Self::Receiver {
        NativeMessagingReceiver {
            receiver: Mutex::new(self.incoming_tx.subscribe()),
        }
    }
}

type BridgeIpcClient = IpcClientImpl<
    NoiseCryptoProvider,
    NativeMessagingBackend,
    InMemorySessionRepository<NoiseCryptoProviderState>,
>;

struct GetBiometricsStatusHandler {
    biometrics: Arc<BiometricLockSystem>,
}

impl RpcHandler for GetBiometricsStatusHandler {
    type Request = GetBiometricsStatusRequest;

    async fn handle(&self, request: Self::Request) -> BiometricsStatus {
        let user_id = request.user_id.to_string();
        if !self.biometrics.has_persistent(&user_id).await.unwrap_or(false) {
            return BiometricsStatus::NotEnabled;
        }
        if self.biometrics.authenticate_available().await.unwrap_or(false) {
            BiometricsStatus::Available
        } else {
            BiometricsStatus::HardwareUnavailable
        }
    }
}

struct UnlockBiometricsHandler {
    biometrics: Arc<BiometricLockSystem>,
}

impl RpcHandler for UnlockBiometricsHandler {
    type Request = UnlockBiometricsRequest;

    async fn handle(&self, request: Self::Request) -> UnlockBiometricsResponse {
        let user_id = request.user_id.to_string();
        let unlocked = self.biometrics.unlock(&user_id, Vec::new()).await;
        let user_key = match unlocked {
            Ok(key_bytes) => {
                let encoded = BitwardenLegacyKeyBytes::from(key_bytes);
                match SymmetricCryptoKey::try_from(&encoded) {
                    Ok(key) => Some(key),
                    Err(error) => {
                        eprintln!(
                            "bitwarden-hello-bridge: failed to parse unlocked user key: {error}"
                        );
                        None
                    }
                }
            }
            Err(error) => {
                eprintln!("bitwarden-hello-bridge: Windows Hello unlock failed: {error:#}");
                None
            }
        };
        UnlockBiometricsResponse { user_key }
    }
}

struct AuthenticateBiometricsHandler {
    biometrics: Arc<BiometricLockSystem>,
}

impl RpcHandler for AuthenticateBiometricsHandler {
    type Request = AuthenticateBiometricsRequest;

    async fn handle(&self, _: Self::Request) -> bool {
        self.biometrics
            .authenticate(Vec::new(), "Unlock your vault".to_owned())
            .await
            .unwrap_or(false)
    }
}

pub struct SdkIpcHost {
    renderer_backend: NativeMessagingBackend,
    main_backend: NativeMessagingBackend,
    _renderer_client: BridgeIpcClient,
    _main_client: BridgeIpcClient,
    cancellation_token: CancellationToken,
}

impl SdkIpcHost {
    pub async fn start(
        writer: NativeMessagingWriter,
        biometrics: Arc<BiometricLockSystem>,
    ) -> Result<Self> {
        let cancellation_token = CancellationToken::new();

        let renderer_backend =
            NativeMessagingBackend::new(writer.clone(), Some(Source::DesktopRenderer));
        let renderer_client = IpcClientImpl::new(
            NoiseCryptoProvider::new(),
            renderer_backend.clone(),
            InMemorySessionRepository::new(HashMap::new()),
        );
        renderer_client
            .register_rpc_handler(DiscoverHandler::new(DiscoverResponse {
                version: DISCOVER_VERSION.to_owned(),
            }))
            .await;
        renderer_client
            .register_rpc_handler(GetBiometricsStatusHandler {
                biometrics: Arc::clone(&biometrics),
            })
            .await;
        renderer_client
            .register_rpc_handler(UnlockBiometricsHandler {
                biometrics: Arc::clone(&biometrics),
            })
            .await;
        renderer_client
            .register_rpc_handler(AuthenticateBiometricsHandler { biometrics })
            .await;
        renderer_client
            .start(Some(cancellation_token.clone()))
            .await
            .context("starting desktop renderer SDK IPC client")?;

        let main_backend = NativeMessagingBackend::new(writer, None);
        let main_client = IpcClientImpl::new(
            NoiseCryptoProvider::new(),
            main_backend.clone(),
            InMemorySessionRepository::new(HashMap::new()),
        );
        main_client
            .register_rpc_handler(DiscoverHandler::new(DiscoverResponse {
                version: DISCOVER_VERSION.to_owned(),
            }))
            .await;
        main_client
            .start(Some(cancellation_token.clone()))
            .await
            .context("starting desktop main SDK IPC client")?;

        Ok(Self {
            renderer_backend,
            main_backend,
            _renderer_client: renderer_client,
            _main_client: main_client,
            cancellation_token,
        })
    }

    pub fn handle_wire_message(&self, value: Value) -> Result<()> {
        let envelope: IncomingIpcEnvelope =
            serde_json::from_value(value).context("parsing incoming SDK IPC envelope")?;
        if envelope.kind != IPC_MESSAGE_TYPE {
            bail!("unexpected SDK IPC envelope type: {}", envelope.kind);
        }

        let message = IncomingMessage {
            payload: envelope.message.payload,
            destination: envelope.message.destination.clone(),
            source: Source::BrowserBackground {
                id: HostId::Id(BROWSER_CLIENT_ID),
            },
            topic: envelope.message.topic,
        };

        match message.destination {
            Endpoint::DesktopRenderer => self.renderer_backend.push_incoming(message),
            Endpoint::DesktopMain => self.main_backend.push_incoming(message),
            destination => bail!("unsupported SDK IPC destination: {destination:?}"),
        }

        Ok(())
    }

    pub fn shutdown(&self) {
        self.cancellation_token.cancel();
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{BitwardenLegacyKeyBytes, SymmetricCryptoKey};

    use super::{
        BiometricsStatus, GetBiometricsStatusRequest, UnlockBiometricsResponse, UserId,
    };

    #[test]
    fn user_id_and_biometrics_types_round_trip_in_json() {
        let user_id: UserId = "12345678-1234-1234-1234-123456789abc".parse().unwrap();
        let req = GetBiometricsStatusRequest { user_id };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: GetBiometricsStatusRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.user_id, user_id);
        assert_eq!(decoded.user_id.to_string(), "12345678-1234-1234-1234-123456789abc");

        let status_json = serde_json::to_string(&BiometricsStatus::Available).unwrap();
        let decoded_status: BiometricsStatus = serde_json::from_str(&status_json).unwrap();
        assert_eq!(decoded_status, BiometricsStatus::Available);
    }

    #[test]
    fn unlock_response_round_trips_legacy_64_byte_user_key() {
        let raw_key: Vec<u8> = (0u8..64).collect();
        let encoded = BitwardenLegacyKeyBytes::from(raw_key.clone());
        let user_key = SymmetricCryptoKey::try_from(&encoded).unwrap();
        let response = UnlockBiometricsResponse {
            user_key: Some(user_key.clone()),
        };

        let serialized = serde_json::to_vec(&response).unwrap();
        let deserialized: UnlockBiometricsResponse = serde_json::from_slice(&serialized).unwrap();
        assert_eq!(
            deserialized.user_key.unwrap().to_encoded().as_ref(),
            raw_key.as_slice()
        );
    }
}
