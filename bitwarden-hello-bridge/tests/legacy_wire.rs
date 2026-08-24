use std::{
    io::{Read, Write},
    process::{ChildStdin, ChildStdout, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use bitwarden_hello_bridge::legacy_crypto::{decrypt, encrypt};
use rand::rngs::OsRng;
use rsa::{pkcs8::EncodePublicKey, Oaep, RsaPrivateKey, RsaPublicKey};
use serde::Serialize;
use serde_json::{json, Value};
use sha1::Sha1;
use zeroize::Zeroizing;

#[test]
fn browser_legacy_handshake_and_status_round_trip() {
    let executable = env!("CARGO_BIN_EXE_bitwarden-hello-bridge");
    let mut child = Command::new(executable)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();

    let connected = read_frame(&mut output);
    assert_eq!(connected["command"], "connected");

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let public_key = RsaPublicKey::from(&private_key)
        .to_public_key_der()
        .unwrap();
    let app_id = "integration-test-app";
    let user_id = "12345678-1234-1234-1234-123456789abc";

    write_frame(
        &mut input,
        &json!({
            "appId": app_id,
            "message": {
                "command": "setupEncryption",
                "messageId": 1,
                "publicKey": BASE64.encode(public_key.as_bytes()),
                "timestamp": now_millis(),
                "userId": user_id,
            }
        }),
    );

    let setup_response = read_frame(&mut output);
    assert_eq!(setup_response["command"], "setupEncryption");
    assert_eq!(setup_response["appId"], app_id);
    let encrypted_session_key = BASE64
        .decode(setup_response["sharedSecret"].as_str().unwrap())
        .unwrap();
    let session_key = Zeroizing::new(
        private_key
            .decrypt(Oaep::new::<Sha1>(), &encrypted_session_key)
            .unwrap(),
    );
    assert_eq!(session_key.len(), 64);

    let command = serde_json::to_vec(&json!({
        "command": "getBiometricsStatus",
        "messageId": 42,
        "timestamp": now_millis(),
        "userId": user_id,
    }))
    .unwrap();
    let encrypted_command = encrypt(&command, &session_key).unwrap();
    write_frame(
        &mut input,
        &json!({
            "appId": app_id,
            "message": serde_json::to_value(encrypted_command).unwrap(),
        }),
    );

    let encrypted_response = read_frame(&mut output);
    assert_eq!(encrypted_response["appId"], app_id);
    assert_eq!(encrypted_response["messageId"], 42);
    let enc_string = encrypted_response["message"]["encryptedString"]
        .as_str()
        .unwrap();
    let plaintext = decrypt(enc_string, &session_key).unwrap();
    let response: Value = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(response["command"], "getBiometricsStatus");
    assert_eq!(response["messageId"], 42);
    assert!(matches!(response["response"].as_u64(), Some(0 | 2)));

    drop(input);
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

fn read_frame(output: &mut ChildStdout) -> Value {
    let mut length = [0_u8; 4];
    output.read_exact(&mut length).unwrap();
    let mut payload = vec![0_u8; u32::from_ne_bytes(length) as usize];
    output.read_exact(&mut payload).unwrap();
    serde_json::from_slice(&payload).unwrap()
}

fn now_millis() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}
