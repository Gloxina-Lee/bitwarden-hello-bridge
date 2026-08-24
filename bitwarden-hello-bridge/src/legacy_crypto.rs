use aes::Aes256;
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cbc::{
    cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit},
    Decryptor, Encryptor,
};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rsa::{pkcs1::DecodeRsaPublicKey, pkcs8::DecodePublicKey, Oaep, RsaPublicKey};
use serde::Serialize;
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

const ENCRYPTION_TYPE_AES_CBC_256_HMAC_SHA256: u8 = 2;
const AES_KEY_LENGTH: usize = 32;
const HMAC_KEY_LENGTH: usize = 32;
const IV_LENGTH: usize = 16;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncString {
    encrypted_string: String,
    encryption_type: u8,
    data: String,
    iv: String,
    mac: String,
}

pub fn make_session_key() -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(vec![0_u8; AES_KEY_LENGTH + HMAC_KEY_LENGTH]);
    OsRng.fill_bytes(&mut key);
    key
}

pub fn encrypt_session_key(public_key_der: &[u8], session_key: &[u8]) -> Result<Vec<u8>> {
    let public_key = RsaPublicKey::from_public_key_der(public_key_der)
        .or_else(|_| RsaPublicKey::from_pkcs1_der(public_key_der))
        .context("parsing the browser RSA public key")?;
    public_key
        .encrypt(&mut OsRng, Oaep::new::<Sha1>(), session_key)
        .context("encrypting the session key with RSA-OAEP-SHA1")
}

pub fn encrypt(plaintext: &[u8], session_key: &[u8]) -> Result<EncString> {
    let (encryption_key, authentication_key) = split_session_key(session_key)?;

    let mut iv = [0_u8; IV_LENGTH];
    OsRng.fill_bytes(&mut iv);
    let ciphertext = Encryptor::<Aes256>::new_from_slices(encryption_key, &iv)
        .map_err(|error| anyhow!("initializing AES-CBC: {error}"))?
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut authenticator = HmacSha256::new_from_slice(authentication_key)
        .map_err(|error| anyhow!("initializing HMAC-SHA256: {error}"))?;
    authenticator.update(&iv);
    authenticator.update(&ciphertext);
    let mac = authenticator.finalize().into_bytes();

    let iv = BASE64.encode(iv);
    let data = BASE64.encode(ciphertext);
    let mac = BASE64.encode(mac);
    let encrypted_string = format!("{ENCRYPTION_TYPE_AES_CBC_256_HMAC_SHA256}.{iv}|{data}|{mac}");

    Ok(EncString {
        encrypted_string,
        encryption_type: ENCRYPTION_TYPE_AES_CBC_256_HMAC_SHA256,
        data,
        iv,
        mac,
    })
}

pub fn decrypt(encrypted_string: &str, session_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (encryption_key, authentication_key) = split_session_key(session_key)?;
    let Some((encryption_type, encoded_parts)) = encrypted_string.split_once('.') else {
        bail!("encrypted message has no encryption-type prefix");
    };
    if encryption_type != ENCRYPTION_TYPE_AES_CBC_256_HMAC_SHA256.to_string() {
        bail!("unsupported encrypted-message type: {encryption_type}");
    }

    let mut parts = encoded_parts.split('|');
    let iv = decode_part(parts.next(), "IV")?;
    let ciphertext = decode_part(parts.next(), "ciphertext")?;
    let mac = decode_part(parts.next(), "MAC")?;
    if parts.next().is_some() || iv.len() != IV_LENGTH {
        bail!("malformed encrypted message");
    }

    let mut authenticator = HmacSha256::new_from_slice(authentication_key)
        .map_err(|error| anyhow!("initializing HMAC-SHA256: {error}"))?;
    authenticator.update(&iv);
    authenticator.update(&ciphertext);
    authenticator
        .verify_slice(&mac)
        .map_err(|_| anyhow!("encrypted-message MAC verification failed"))?;

    let plaintext = Decryptor::<Aes256>::new_from_slices(encryption_key, &iv)
        .map_err(|error| anyhow!("initializing AES-CBC: {error}"))?
        .decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
        .map_err(|_| anyhow!("invalid AES-CBC padding"))?;
    Ok(Zeroizing::new(plaintext))
}

pub fn base64_encode(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

pub fn base64_decode(value: &str) -> Result<Vec<u8>> {
    BASE64.decode(value).context("decoding base64")
}

fn split_session_key(session_key: &[u8]) -> Result<(&[u8], &[u8])> {
    if session_key.len() != AES_KEY_LENGTH + HMAC_KEY_LENGTH {
        bail!("invalid session-key length: {}", session_key.len());
    }
    Ok(session_key.split_at(AES_KEY_LENGTH))
}

fn decode_part(part: Option<&str>, name: &str) -> Result<Vec<u8>> {
    let value = part.ok_or_else(|| anyhow!("encrypted message has no {name}"))?;
    BASE64
        .decode(value)
        .with_context(|| format!("decoding encrypted-message {name}"))
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use rand::rngs::OsRng;
    use rsa::{
        pkcs8::{EncodePublicKey, LineEnding},
        Oaep, RsaPrivateKey, RsaPublicKey,
    };
    use sha1::Sha1;

    use super::{decrypt, encrypt, encrypt_session_key, make_session_key};

    #[test]
    fn encryption_round_trip_and_tamper_detection() {
        let key = make_session_key();
        let encrypted = encrypt(b"hello Bitwarden", &key).unwrap();
        let decrypted = decrypt(&encrypted.encrypted_string, &key).unwrap();
        assert_eq!(decrypted.as_slice(), b"hello Bitwarden");

        let mut pieces: Vec<String> = encrypted
            .encrypted_string
            .split('|')
            .map(str::to_owned)
            .collect();
        let mut mac = BASE64.decode(&pieces[2]).unwrap();
        mac[0] ^= 1;
        pieces[2] = BASE64.encode(mac);
        assert!(decrypt(&pieces.join("|"), &key).is_err());
    }

    #[test]
    fn rsa_session_key_uses_browser_compatible_spki_der() {
        let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let public_key = RsaPublicKey::from(&private_key);
        let public_der = public_key.to_public_key_der().unwrap();
        let session_key = make_session_key();

        let ciphertext = encrypt_session_key(public_der.as_bytes(), &session_key).unwrap();
        let decrypted = private_key
            .decrypt(Oaep::new::<Sha1>(), &ciphertext)
            .unwrap();
        assert_eq!(decrypted, *session_key);

        // Keep the trait imported by rustc on versions where DER display helpers are feature-gated.
        let _ = public_key.to_public_key_pem(LineEnding::LF).unwrap();
    }
}
