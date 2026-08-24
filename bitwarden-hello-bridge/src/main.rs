use std::env;

use anyhow::{bail, Context, Result};
use biometric::{BiometricLockSystem, BiometricTrait};
use bitwarden_hello_bridge::{looks_like_user_id, protocol};
use zeroize::Zeroizing;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("bitwarden-hello-bridge: {error:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let arguments: Vec<String> = env::args().skip(1).collect();

    match arguments.first().map(String::as_str) {
        Some("help" | "--help" | "-h") => {
            print_help();
            Ok(())
        }
        Some("version" | "--version" | "-V") => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("probe") => {
            let user_id = required_user_id(&arguments)?;
            probe(user_id).await
        }
        Some("test-unlock") => {
            let user_id = required_user_id(&arguments)?;
            test_unlock(user_id).await
        }
        Some("serve") | None => protocol::serve().await,
        // Chromium launches native hosts with the extension origin and, on Windows, a window
        // handle. Firefox supplies its manifest path and extension ID. Any non-CLI invocation is
        // therefore native-messaging mode.
        Some(_) => protocol::serve().await,
    }
}

fn required_user_id(arguments: &[String]) -> Result<&str> {
    let Some(user_id) = arguments.get(1).map(String::as_str) else {
        bail!("missing Bitwarden user ID");
    };
    if !looks_like_user_id(user_id) {
        bail!("invalid Bitwarden user ID; expected a GUID");
    }
    Ok(user_id)
}

async fn probe(user_id: &str) -> Result<()> {
    let biometrics = BiometricLockSystem::new();
    let hello_available = biometrics
        .authenticate_available()
        .await
        .context("checking Windows Hello availability")?;
    let persistent_key = biometrics
        .has_persistent(user_id)
        .await
        .context("checking the Bitwarden persistent credential")?;

    println!(
        "{}",
        serde_json::json!({
            "windowsHelloAvailable": hello_available,
            "persistentCredentialPresent": persistent_key,
            "userId": user_id,
        })
    );
    Ok(())
}

async fn test_unlock(user_id: &str) -> Result<()> {
    let biometrics = BiometricLockSystem::new();
    if !biometrics
        .has_persistent(user_id)
        .await
        .context("checking the Bitwarden persistent credential")?
    {
        bail!("no BitwardenBiometricsV2 credential exists for this user");
    }

    let key = Zeroizing::new(
        biometrics
            .unlock(&user_id.to_owned(), Vec::new())
            .await
            .context("unlocking the persistent credential with Windows Hello")?,
    );
    println!(
        "Windows Hello unlock succeeded; recovered a {}-byte Bitwarden user key (not displayed).",
        key.len()
    );
    Ok(())
}

fn print_help() {
    println!(
        "bitwarden-hello-bridge {}\n\n\
         Usage:\n  \
           bitwarden-hello-bridge probe <user-id>\n  \
           bitwarden-hello-bridge test-unlock <user-id>\n  \
           bitwarden-hello-bridge serve\n\n\
         Running without a recognized command starts the browser native-messaging host.\n\
         The test-unlock command never prints the recovered vault key.",
        env!("CARGO_PKG_VERSION")
    );
}
