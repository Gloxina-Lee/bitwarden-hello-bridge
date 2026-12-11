use std::{
    collections::HashMap,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use biometric::{BiometricLockSystem, BiometricTrait};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{
    legacy_crypto::{
        base64_decode, base64_encode, decrypt, encrypt, encrypt_session_key, make_session_key,
        EncString,
    },
    native_messaging::{spawn_stdin_reader, NativeMessagingWriter},
    sdk_ipc::{SdkIpcHost, IPC_MESSAGE_TYPE},
};

const MESSAGE_VALIDITY_MILLIS: i64 = 10_000;

const STATUS_AVAILABLE: u8 = 0;
const STATUS_HARDWARE_UNAVAILABLE: u8 = 2;
const STATUS_NOT_ENABLED_IN_CONNECTED_APP: u8 = 8;

const COMMAND_AUTHENTICATE: &str = "authenticateWithBiometrics";
const COMMAND_GET_STATUS: &str = "getBiometricsStatus";
const COMMAND_UNLOCK: &str = "unlockWithBiometricsForUser";
const COMMAND_GET_STATUS_FOR_USER: &str = "getBiometricsStatusForUser";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyOuterMessage {
    app_id: String,
    message: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetupMessage {
    command: String,
    public_key: String,
    user_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommandMessage {
    command: String,
    message_id: i64,
    user_id: Option<String>,
    timestamp: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedOuterMessage<'a> {
    app_id: &'a str,
    message_id: i64,
    message: EncString,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnlockResponse<'a> {
    command: &'static str,
    message_id: i64,
    response: bool,
    timestamp: i64,
    user_key_b64: &'a str,
}

pub async fn serve() -> Result<()> {
    let writer = NativeMessagingWriter::new();
    let biometrics = Arc::new(BiometricLockSystem::new());
    let sdk_ipc = SdkIpcHost::start(writer.clone(), Arc::clone(&biometrics)).await?;
    let mut sessions: HashMap<String, Zeroizing<Vec<u8>>> = HashMap::new();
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

        if message.get("type").and_then(Value::as_str) == Some(IPC_MESSAGE_TYPE) {
            if let Err(error) = sdk_ipc.handle_wire_message(message) {
                eprintln!("bitwarden-hello-bridge: ignored invalid SDK IPC request: {error:#}");
            }
            continue;
        }

        if let Err(error) =
            handle_legacy_message(&writer, &biometrics, &mut sessions, message).await
        {
            eprintln!("bitwarden-hello-bridge: ignored invalid request: {error:#}");
        }
    }

    sdk_ipc.shutdown();
    read_result
}

async fn handle_legacy_message(
    native_messaging: &NativeMessagingWriter,
    biometrics: &BiometricLockSystem,
    sessions: &mut HashMap<String, Zeroizing<Vec<u8>>>,
    value: Value,
) -> Result<()> {
    let outer: LegacyOuterMessage =
        serde_json::from_value(value).context("parsing the legacy outer message")?;

    if outer.message.get("command").and_then(Value::as_str) == Some("setupEncryption") {
        return setup_encryption(native_messaging, sessions, outer).await;
    }

    let Some(session_key) = sessions.get(&outer.app_id) else {
        native_messaging.write(&json!({
            "command": "invalidateEncryption",
            "appId": outer.app_id,
        }))?;
        return Ok(());
    };

    let encrypted_string = extract_encrypted_string(&outer.message)?;
    let plaintext = decrypt(encrypted_string, session_key)?;
    let command: CommandMessage =
        serde_json::from_slice(&plaintext).context("parsing the decrypted command")?;
    validate_timestamp(command.timestamp)?;

    match command.command.as_str() {
        COMMAND_AUTHENTICATE => {
            let authenticated = biometrics
                .authenticate(Vec::new(), "Unlock your vault".to_owned())
                .await
                .unwrap_or(false);
            send_response(
                native_messaging,
                &outer.app_id,
                command.message_id,
                session_key,
                &json!({
                    "command": COMMAND_AUTHENTICATE,
                    "messageId": command.message_id,
                    "response": authenticated,
                    "timestamp": now_millis()?,
                }),
            )
        }
        COMMAND_GET_STATUS => {
            let response = if biometrics.authenticate_available().await.unwrap_or(false) {
                STATUS_AVAILABLE
            } else {
                STATUS_HARDWARE_UNAVAILABLE
            };
            send_response(
                native_messaging,
                &outer.app_id,
                command.message_id,
                session_key,
                &json!({
                    "command": COMMAND_GET_STATUS,
                    "messageId": command.message_id,
                    "response": response,
                    "timestamp": now_millis()?,
                }),
            )
        }
        COMMAND_GET_STATUS_FOR_USER => {
            let user_id = command.user_id.as_deref().context("missing userId")?;
            let response = status_for_user(biometrics, user_id).await;
            send_response(
                native_messaging,
                &outer.app_id,
                command.message_id,
                session_key,
                &json!({
                    "command": COMMAND_GET_STATUS_FOR_USER,
                    "messageId": command.message_id,
                    "response": response,
                    "timestamp": now_millis()?,
                }),
            )
        }
        COMMAND_UNLOCK => {
            let user_id = command.user_id.as_deref().context("missing userId")?;
            let unlocked_key = biometrics.unlock(&user_id.to_owned(), Vec::new()).await;
            match unlocked_key {
                Ok(key) => {
                    let key = Zeroizing::new(key);
                    let key_base64 = Zeroizing::new(base64_encode(&key));
                    let response = UnlockResponse {
                        command: COMMAND_UNLOCK,
                        message_id: command.message_id,
                        response: true,
                        timestamp: now_millis()?,
                        user_key_b64: key_base64.as_str(),
                    };
                    send_response(
                        native_messaging,
                        &outer.app_id,
                        command.message_id,
                        session_key,
                        &response,
                    )
                }
                Err(error) => {
                    eprintln!("bitwarden-hello-bridge: Windows Hello unlock failed: {error:#}");
                    send_response(
                        native_messaging,
                        &outer.app_id,
                        command.message_id,
                        session_key,
                        &json!({
                            "command": COMMAND_UNLOCK,
                            "messageId": command.message_id,
                            "response": false,
                            "timestamp": now_millis()?,
                        }),
                    )
                }
            }
        }
        command => bail!("unsupported legacy command: {command}"),
    }
}

async fn setup_encryption(
    native_messaging: &NativeMessagingWriter,
    sessions: &mut HashMap<String, Zeroizing<Vec<u8>>>,
    outer: LegacyOuterMessage,
) -> Result<()> {
    let setup: SetupMessage =
        serde_json::from_value(outer.message).context("parsing setupEncryption")?;
    if setup.command != "setupEncryption" || !crate::looks_like_user_id(&setup.user_id) {
        bail!("invalid setupEncryption request");
    }

    let public_key = base64_decode(&setup.public_key)?;
    let session_key = make_session_key();
    let encrypted_secret = encrypt_session_key(&public_key, &session_key)?;

    native_messaging.write(&json!({
        "appId": outer.app_id,
        "command": "setupEncryption",
        "messageId": -1,
        "sharedSecret": base64_encode(&encrypted_secret),
    }))?;
    sessions.insert(outer.app_id, session_key);
    Ok(())
}

async fn status_for_user(biometrics: &BiometricLockSystem, user_id: &str) -> u8 {
    if !biometrics.has_persistent(user_id).await.unwrap_or(false) {
        return STATUS_NOT_ENABLED_IN_CONNECTED_APP;
    }
    if biometrics.authenticate_available().await.unwrap_or(false) {
        STATUS_AVAILABLE
    } else {
        STATUS_HARDWARE_UNAVAILABLE
    }
}

fn send_response<T: Serialize>(
    native_messaging: &NativeMessagingWriter,
    app_id: &str,
    message_id: i64,
    session_key: &[u8],
    response: &T,
) -> Result<()> {
    let plaintext =
        Zeroizing::new(serde_json::to_vec(response).context("serializing the decrypted response")?);
    let encrypted = encrypt(&plaintext, session_key)?;
    native_messaging.write(&EncryptedOuterMessage {
        app_id,
        message_id,
        message: encrypted,
    })
}

fn extract_encrypted_string(message: &Value) -> Result<&str> {
    if let Some(value) = message.as_str() {
        return Ok(value);
    }
    message
        .get("encryptedString")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("message does not contain an EncString"))
}

fn validate_timestamp(timestamp: i64) -> Result<()> {
    let difference = now_millis()?.saturating_sub(timestamp).abs();
    if difference > MESSAGE_VALIDITY_MILLIS {
        bail!("message timestamp is outside the validity window");
    }
    Ok(())
}

fn now_millis() -> Result<i64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    i64::try_from(duration.as_millis()).context("system time does not fit in i64")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{extract_encrypted_string, validate_timestamp};

    #[test]
    fn accepts_both_enc_string_wire_representations() {
        assert_eq!(
            extract_encrypted_string(&json!("2.a|b|c")).unwrap(),
            "2.a|b|c"
        );
        assert_eq!(
            extract_encrypted_string(&json!({ "encryptedString": "2.a|b|c" })).unwrap(),
            "2.a|b|c"
        );
    }

    #[test]
    fn rejects_stale_messages() {
        assert!(validate_timestamp(0).is_err());
    }
}
