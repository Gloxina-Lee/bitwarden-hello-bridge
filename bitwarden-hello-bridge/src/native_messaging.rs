use std::{
    io::{self, Read, Write},
    sync::{Arc, Mutex},
    thread,
};

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::mpsc;

const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct NativeMessagingWriter {
    output: Arc<Mutex<io::Stdout>>,
}

impl Default for NativeMessagingWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeMessagingWriter {
    pub fn new() -> Self {
        Self {
            output: Arc::new(Mutex::new(io::stdout())),
        }
    }

    pub fn write<T: Serialize>(&self, message: &T) -> Result<()> {
        let payload = serde_json::to_vec(message).context("serializing native-messaging JSON")?;
        if payload.len() > MAX_MESSAGE_SIZE {
            bail!("native-messaging response is too large: {}", payload.len());
        }

        let mut output = self
            .output
            .lock()
            .map_err(|_| anyhow!("native-messaging stdout lock poisoned"))?;
        output
            .write_all(&(payload.len() as u32).to_ne_bytes())
            .context("writing native-messaging frame length")?;
        output
            .write_all(&payload)
            .context("writing native-messaging frame body")?;
        output.flush().context("flushing native-messaging output")
    }
}

pub fn spawn_stdin_reader() -> mpsc::UnboundedReceiver<Result<Value>> {
    let (sender, receiver) = mpsc::unbounded_channel();
    thread::spawn(move || {
        let mut input = io::stdin();
        loop {
            match read_frame(&mut input) {
                Ok(Some(message)) => {
                    if sender.send(Ok(message)).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    let _ = sender.send(Err(error));
                    break;
                }
            }
        }
    });
    receiver
}

fn read_frame<R: Read>(input: &mut R) -> Result<Option<Value>> {
    let mut length_bytes = [0_u8; 4];
    let bytes_read = input
        .read(&mut length_bytes[..1])
        .context("reading native-messaging frame length")?;
    if bytes_read == 0 {
        return Ok(None);
    }
    input
        .read_exact(&mut length_bytes[1..])
        .context("reading native-messaging frame length")?;

    let length = u32::from_ne_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_MESSAGE_SIZE {
        bail!("invalid native-messaging frame length: {length}");
    }

    let mut payload = vec![0_u8; length];
    input
        .read_exact(&mut payload)
        .context("reading native-messaging frame body")?;
    serde_json::from_slice(&payload)
        .context("parsing native-messaging JSON")
        .map(Some)
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_length_prefix_is_four_bytes() {
        assert_eq!(42_u32.to_ne_bytes().len(), 4);
    }
}
