use std::sync::Arc;

use anyhow::Result;
use biometric::BiometricLockSystem;
use serde_json::{json, Value};

use crate::{
    native_messaging::{spawn_stdin_reader, NativeMessagingWriter},
    sdk_ipc::{SdkIpcHost, IPC_MESSAGE_TYPE},
};

pub async fn serve() -> Result<()> {
    let writer = NativeMessagingWriter::new();
    let biometrics = Arc::new(BiometricLockSystem::new());
    let sdk_ipc = SdkIpcHost::start(writer.clone(), biometrics).await?;
    let mut incoming = spawn_stdin_reader();

    writer.write(&json!({ "command": "connected" }))?;

    let mut read_result = Ok(());
    while let Some(frame) = incoming.recv().await {
        let message = match frame {
            Ok(message) => message,
            Err(error) => {
                read_result = Err(error);
                break;
            }
        };

        if message.get("type").and_then(Value::as_str) != Some(IPC_MESSAGE_TYPE) {
            eprintln!("bitwarden-hello-bridge: ignored non-SDK-IPC message");
            continue;
        }

        if let Err(error) = sdk_ipc.handle_wire_message(message) {
            eprintln!("bitwarden-hello-bridge: ignored invalid SDK IPC request: {error:#}");
        }
    }

    sdk_ipc.shutdown();
    read_result
}
