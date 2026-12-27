use chrono::Utc;
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};
use zkpay::{
    payment::{PaymentEvent, PaymentProvider, PaymentStatus, SimulatedProvider},
    receipt::ReceiptSigner,
    selective::{self, TRUSTED_KEYS_FILE},
    sms::MockSms,
    storage::Store,
    ussd::UssdService,
};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("INVALID: {reason}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), &'static str> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [command, presentation_path] if command == "verify" => {
            let output = verify_file(
                Path::new(presentation_path),
                Path::new(TRUSTED_KEYS_FILE),
                "zkpay-local.sqlite3",
            )
            .await
            .map_err(|error| error.safe_reason())?;
            print!("{output}");
            Ok(())
        }
        [command] if command == "demo" => run_demo_issuance().await,
        [] => run_demo().await.map_err(|_| "local simulation failed"),
        _ => Err("usage: zkpay-local [demo | verify <presentation-file>]"),
    }
}

async fn run_demo_issuance() -> Result<(), &'static str> {
    let provider = SimulatedProvider::demo();
    let issuer = selective::ReceiptIssuer::generate_from_os("zkpay-local-demo-issuer")
        .map_err(|error| error.safe_reason())?;
    let public_key = issuer.public_key();
    let transaction_id = format!("demo-tx-{}", hex::encode(&public_key.to_bytes()[..16]));
    let event = PaymentEvent {
        provider: provider.provider_id().into(),
        provider_reference: transaction_id,
        sender_id: "synthetic-demo-payer".into(),
        recipient_id: "synthetic-demo-merchant".into(),
        recipient_name: "Synthetic Demo Merchant".into(),
        amount_minor: 50000,
        currency: "KES".into(),
        paid_at: Utc::now(),
        status: PaymentStatus::Successful,
    };
    let authenticated = provider
        .authenticate(event)
        .map_err(|_| "could not authenticate simulated payment")?;
    let issued = issuer
        .issue_authenticated_payment_with_optional_fields(
            &authenticated,
            &provider,
            std::collections::BTreeMap::from([
                ("payer_name".into(), "Synthetic Demo Payer".into()),
                ("payer_phone".into(), "synthetic-phone-0000".into()),
                ("account_balance".into(), "1000000".into()),
                ("payment_note".into(), "synthetic hidden demo note".into()),
            ]),
        )
        .map_err(|error| error.safe_reason())?;
    let presentation = issued
        .present(&selective::REQUIRED_DISCLOSURE_FIELDS)
        .map_err(|error| error.safe_reason())?;
    let presentation_bytes = serde_json::to_vec_pretty(&presentation)
        .map_err(|_| "could not encode demo presentation")?;
    let trusted_keys = serde_json::json!({
        "keys": {
            "zkpay-local-demo-issuer": hex::encode(public_key.to_bytes())
        }
    });
    let trusted_key_bytes =
        serde_json::to_vec_pretty(&trusted_keys).map_err(|_| "could not encode demo key file")?;

    write_demo_outputs(
        Path::new("zkpay-demo-presentation.json"),
        &presentation_bytes,
        Path::new(selective::TRUSTED_KEYS_FILE),
        &trusted_key_bytes,
    )?;
    println!("Created zkpay-demo-presentation.json with required fields only.");
    println!(
        "Created {} with the matching public key.",
        selective::TRUSTED_KEYS_FILE
    );
    println!("The demo private key remained in memory and was not written.");
    Ok(())
}

fn write_demo_outputs(
    presentation_path: &Path,
    presentation: &[u8],
    trusted_keys_path: &Path,
    trusted_keys: &[u8],
) -> Result<(), &'static str> {
    if presentation_path.exists() || trusted_keys_path.exists() {
        return Err("demo output exists; refusing to overwrite");
    }
    let mut created: Vec<PathBuf> = Vec::new();
    for (path, bytes) in [
        (presentation_path, presentation),
        (trusted_keys_path, trusted_keys),
    ] {
        let mut file = match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(file) => file,
            Err(error) => {
                for created_path in &created {
                    let _ = std::fs::remove_file(created_path);
                }
                return Err(if error.kind() == std::io::ErrorKind::AlreadyExists {
                    "demo output exists; refusing to overwrite"
                } else {
                    "could not write demo outputs"
                });
            }
        };
        created.push(path.to_path_buf());
        if file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .is_err()
        {
            for created_path in &created {
                let _ = std::fs::remove_file(created_path);
            }
            return Err("could not write demo outputs");
        }
    }
    Ok(())
}

async fn verify_file(
    presentation_path: &Path,
    trusted_keys_path: &Path,
    database_path: &str,
) -> Result<String, selective::VerifyError> {
    let presentation = selective::read_presentation(presentation_path)?;
    let keys = selective::load_trusted_keys(trusted_keys_path)?;
    let store = Store::open(database_path)
        .await
        .map_err(|_| selective::VerifyError::Storage)?;
    let verified = store.verify_and_record(&presentation, &keys).await?;
    Ok(selective::format_valid_output(&verified))
}

async fn run_demo() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::open("zkpay-local.sqlite3").await?;
    let provider = SimulatedProvider::demo();
    let signer = ReceiptSigner::demo();
    let sms = MockSms::default();
    let event = PaymentEvent {
        provider: provider.provider_id().into(),
        provider_reference: format!(
            "demo-transaction-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ),
        sender_id: "demo-payer".into(),
        recipient_id: "demo-merchant".into(),
        recipient_name: "Example Merchant".into(),
        amount_minor: 50000,
        currency: "KES".into(),
        paid_at: Utc::now(),
        status: PaymentStatus::Successful,
    };
    let authenticated = provider.authenticate(event)?;
    let receipt = store
        .ingest(authenticated, &provider, &signer, &sms)
        .await?;
    println!(
        "Local ZKPay simulation complete. Receipt: {}",
        receipt.receipt.receipt_id
    );
    println!(
        "Mock SMS count: {}. No real SMS was sent.",
        sms.messages().len()
    );
    let ussd = UssdService::new(store);
    println!("\nSimulated USSD (*XXX#):");
    println!("{}", ussd.start("demo-session", "demo-payer").await?);
    println!("{}", ussd.input("demo-session", "demo-payer", "1").await?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    use zkpay::{
        payment::{PaymentEvent, PaymentStatus, SimulatedProvider},
        selective::ReceiptIssuer,
    };

    #[tokio::test]
    async fn verify_file_uses_local_config_and_emits_only_revealed_values() {
        let directory = tempfile::tempdir().unwrap();
        let presentation_path = directory.path().join("receipt.json");
        let trusted_path = directory.path().join("trusted.json");
        let database_path = directory.path().join("verify.sqlite3");

        let provider = SimulatedProvider::demo();
        let payment = provider
            .authenticate(PaymentEvent {
                provider: "local-simulator".into(),
                provider_reference: "cli-tx-synthetic".into(),
                sender_id: "synthetic-payer".into(),
                recipient_id: "synthetic-merchant".into(),
                recipient_name: "Synthetic Merchant".into(),
                amount_minor: 50000,
                currency: "KES".into(),
                paid_at: Utc::now(),
                status: PaymentStatus::Successful,
            })
            .unwrap();
        let issuer_key = SigningKey::from_bytes(&[85; 32]);
        let issuer = ReceiptIssuer::new("cli-demo-key", issuer_key.clone());
        let issued = issuer
            .issue_authenticated_payment_with_optional_fields(
                &payment,
                &provider,
                BTreeMap::from([("payer_name".into(), "HIDDEN-CLI-PAYER".into())]),
            )
            .unwrap();
        let presentation = issued
            .present(&[
                "amount",
                "currency",
                "recipient",
                "timestamp",
                "status",
                "transaction_id",
            ])
            .unwrap();
        std::fs::write(
            &presentation_path,
            serde_json::to_vec(&presentation).unwrap(),
        )
        .unwrap();
        let trusted_json = serde_json::json!({"keys": {"cli-demo-key": hex::encode(issuer_key.verifying_key().to_bytes())}});
        std::fs::write(&trusted_path, serde_json::to_vec(&trusted_json).unwrap()).unwrap();

        let output = verify_file(
            &presentation_path,
            &trusted_path,
            database_path.to_str().unwrap(),
        )
        .await
        .unwrap();
        assert!(output.starts_with("VALID\n"));
        assert!(output.contains("currency: KES"));
        assert!(!output.contains("HIDDEN-CLI-PAYER"));
        let replay = verify_file(
            &presentation_path,
            &trusted_path,
            database_path.to_str().unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(replay.safe_reason(), "transaction ID already used");
    }

    #[test]
    fn demo_outputs_refuse_existing_files_without_changing_them() {
        let directory = tempfile::tempdir().unwrap();
        let presentation_path = directory.path().join("presentation.json");
        let trusted_path = directory.path().join("trusted.json");
        std::fs::write(&trusted_path, b"existing operator configuration").unwrap();
        let result = write_demo_outputs(
            &presentation_path,
            b"demo presentation",
            &trusted_path,
            b"demo public key",
        );
        assert_eq!(result, Err("demo output exists; refusing to overwrite"));
        assert!(!presentation_path.exists());
        assert_eq!(
            std::fs::read(trusted_path).unwrap(),
            b"existing operator configuration"
        );
    }
}
