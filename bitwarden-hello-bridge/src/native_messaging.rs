use std::io::{self, Read, Write};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;

const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

pub struct NativeMessaging {
    input: io::Stdin,
    output: io::Stdout,
}

impl Default for NativeMessaging {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeMessaging {
    pub fn new() -> Self {
        Self {
            input: io::stdin(),
            output: io::stdout(),
        }
    }

    pub fn read(&mut self) -> Result<Option<Value>> {
        let mut length_bytes = [0_u8; 4];
        let bytes_read = self
            .input
            .read(&mut length_bytes[..1])
            .context("reading native-messaging frame length")?;
        if bytes_read == 0 {
            return Ok(None);
        }
        self.input
            .read_exact(&mut length_bytes[1..])
            .context("reading native-messaging frame length")?;

        let length = u32::from_ne_bytes(length_bytes) as usize;
        if length == 0 || length > MAX_MESSAGE_SIZE {
            bail!("invalid native-messaging frame length: {length}");
        }

        let mut payload = vec![0_u8; length];
        self.input
            .read_exact(&mut payload)
            .context("reading native-messaging frame body")?;
        serde_json::from_slice(&payload)
            .context("parsing native-messaging JSON")
            .map(Some)
    }

    pub fn write<T: Serialize>(&mut self, message: &T) -> Result<()> {
        let payload = serde_json::to_vec(message).context("serializing native-messaging JSON")?;
        if payload.len() > MAX_MESSAGE_SIZE {
            bail!("native-messaging response is too large: {}", payload.len());
        }

        self.output
            .write_all(&(payload.len() as u32).to_ne_bytes())
            .context("writing native-messaging frame length")?;
        self.output
            .write_all(&payload)
            .context("writing native-messaging frame body")?;
        self.output
            .flush()
            .context("flushing native-messaging output")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_length_prefix_is_four_bytes() {
        assert_eq!(42_u32.to_ne_bytes().len(), 4);
    }
}
