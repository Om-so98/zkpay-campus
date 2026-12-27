use std::str::FromStr;

use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

use crate::{
    ZkPayError,
    payment::{AuthenticatedPaymentEvent, PaymentProvider},
    receipt::{ReceiptSigner, SignedReceipt},
    selective::{self, Presentation, VerifiedPresentation, VerifyError},
    sms::{self, SmsAdapter},
};

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    pub async fn in_memory() -> Result<Self, ZkPayError> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await?;
        Self::initialize(pool).await
    }

    pub async fn open(path: &str) -> Result<Self, ZkPayError> {
        let options =
            SqliteConnectOptions::from_str(&format!("sqlite://{path}"))?.create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;
        Self::initialize(pool).await
    }

    async fn initialize(pool: SqlitePool) -> Result<Self, ZkPayError> {
        sqlx::query("CREATE TABLE IF NOT EXISTS payments (provider TEXT NOT NULL, provider_reference TEXT NOT NULL, payer_id TEXT NOT NULL, recipient_id TEXT NOT NULL, receipt_id TEXT NOT NULL UNIQUE, receipt_json TEXT NOT NULL, sms_sent INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(provider, provider_reference))").execute(&pool).await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS payments_payer ON payments(payer_id)")
            .execute(&pool)
            .await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, receipt_id TEXT NOT NULL, occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").execute(&pool).await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS verified_transaction_ids (transaction_id TEXT PRIMARY KEY, verified_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").execute(&pool).await?;
        Ok(Self { pool })
    }

    pub async fn ingest(
        &self,
        event: AuthenticatedPaymentEvent,
        provider: &dyn PaymentProvider,
        signer: &ReceiptSigner,
        sms_adapter: &dyn SmsAdapter,
    ) -> Result<SignedReceipt, ZkPayError> {
        provider.verify(&event)?;
        let signed = signer.issue(&event.event)?;
        let json = serde_json::to_string(&signed)?;
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query("INSERT INTO payments(provider, provider_reference, payer_id, recipient_id, receipt_id, receipt_json) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(&event.event.provider).bind(&event.event.provider_reference).bind(&event.event.sender_id).bind(&event.event.recipient_id).bind(&signed.receipt.receipt_id).bind(json)
            .execute(&mut *tx).await;
        if let Err(error) = result {
            tx.rollback().await?;
            if matches!(&error, sqlx::Error::Database(db) if db.is_unique_violation()) {
                return Err(ZkPayError::DuplicateEvent);
            }
            return Err(error.into());
        }
        sqlx::query(
            "INSERT INTO audit_events(event_type, receipt_id) VALUES ('payment.accepted', ?)",
        )
        .bind(&signed.receipt.receipt_id)
        .execute(&mut *tx)
        .await?;
        // Receipt is committed before best-effort SMS. SMS adapter failure cannot roll back valid payment evidence.
        tx.commit().await?;
        let message = sms::render(&signed.receipt);
        if sms_adapter.send(message).is_ok() {
            let _ = sqlx::query(
                "UPDATE payments SET sms_sent = 1 WHERE provider = ? AND provider_reference = ?",
            )
            .bind(&event.event.provider)
            .bind(&event.event.provider_reference)
            .execute(&self.pool)
            .await;
        }
        Ok(signed)
    }

    pub async fn by_id_for_payer(
        &self,
        receipt_id: &str,
        payer: &str,
    ) -> Result<SignedReceipt, ZkPayError> {
        let json = sqlx::query_scalar::<_, String>(
            "SELECT receipt_json FROM payments WHERE receipt_id = ? AND payer_id = ?",
        )
        .bind(receipt_id)
        .bind(payer)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ZkPayError::NotFound)?;
        Ok(serde_json::from_str(&json)?)
    }

    pub async fn latest_for_payer(&self, payer: &str) -> Result<SignedReceipt, ZkPayError> {
        let json = sqlx::query_scalar::<_, String>(
            "SELECT receipt_json FROM payments WHERE payer_id = ? ORDER BY rowid DESC LIMIT 1",
        )
        .bind(payer)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ZkPayError::NotFound)?;
        Ok(serde_json::from_str(&json)?)
    }

    pub async fn record_count(&self) -> Result<i64, ZkPayError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM payments")
            .fetch_one(&self.pool)
            .await?)
    }
    pub async fn audit_count(&self) -> Result<i64, ZkPayError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }

    pub async fn verify_and_record(
        &self,
        presentation: &Presentation,
        trusted_keys: &std::collections::HashMap<String, ed25519_dalek::VerifyingKey>,
    ) -> Result<VerifiedPresentation, VerifyError> {
        let verified = selective::verify(presentation, trusted_keys)?;
        let transaction_id = verified
            .revealed
            .iter()
            .find(|(name, _)| name == "transaction_id")
            .map(|(_, value)| value.as_str())
            .ok_or(VerifyError::MissingRequiredField)?;
        let result = sqlx::query("INSERT INTO verified_transaction_ids(transaction_id) VALUES (?)")
            .bind(transaction_id)
            .execute(&self.pool)
            .await;
        match result {
            Ok(_) => Ok(verified),
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => Err(VerifyError::Replay),
            Err(_) => Err(VerifyError::Storage),
        }
    }

    #[cfg(test)]
    pub(crate) async fn verification_recorded_ids_for_test(
        &self,
    ) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT transaction_id FROM verified_transaction_ids ORDER BY transaction_id",
        )
        .fetch_all(&self.pool)
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        payment::{PaymentEvent, PaymentStatus, SimulatedProvider},
        receipt::{self, ReceiptSigner},
        sms::{MockSms, SmsMessage},
    };
    use chrono::Utc;
    use std::collections::HashMap;

    fn signed_event(provider: &SimulatedProvider, reference: &str) -> AuthenticatedPaymentEvent {
        provider
            .authenticate(PaymentEvent {
                provider: "local-simulator".into(),
                provider_reference: reference.into(),
                sender_id: "payer-a".into(),
                recipient_id: "merchant-a".into(),
                recipient_name: "Corner Shop".into(),
                amount_minor: 50000,
                currency: "KES".into(),
                paid_at: Utc::now(),
                status: PaymentStatus::Successful,
            })
            .unwrap()
    }

    #[tokio::test]
    async fn duplicate_and_forged_events_do_not_create_receipts_or_sms() {
        let store = Store::in_memory().await.unwrap();
        let provider = SimulatedProvider::demo();
        let signer = ReceiptSigner::demo();
        let sms = MockSms::default();
        let event = signed_event(&provider, "duplicate-tx");
        let mut forged = event.clone();
        forged.event.recipient_id = "attacker".into();
        assert!(matches!(
            store.ingest(forged, &provider, &signer, &sms).await,
            Err(ZkPayError::ProviderAuthentication)
        ));
        store
            .ingest(event.clone(), &provider, &signer, &sms)
            .await
            .unwrap();
        assert!(matches!(
            store.ingest(event, &provider, &signer, &sms).await,
            Err(ZkPayError::DuplicateEvent)
        ));
        assert_eq!(store.record_count().await.unwrap(), 1);
        assert_eq!(store.audit_count().await.unwrap(), 1);
        assert_eq!(sms.messages().len(), 1);
    }

    #[tokio::test]
    async fn receipt_retrieval_is_payer_scoped_and_signature_verifies() {
        let store = Store::in_memory().await.unwrap();
        let provider = SimulatedProvider::demo();
        let signer = ReceiptSigner::demo();
        let sms = MockSms::default();
        let signed = store
            .ingest(
                signed_event(&provider, "private-tx"),
                &provider,
                &signer,
                &sms,
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .by_id_for_payer(&signed.receipt.receipt_id, "payer-b")
                .await,
            Err(ZkPayError::NotFound)
        ));
        let retrieved = store
            .by_id_for_payer(&signed.receipt.receipt_id, "payer-a")
            .await
            .unwrap();
        let mut trusted = HashMap::new();
        trusted.insert("zkpay-demo-key-1".to_owned(), signer.public_key());
        receipt::verify(&retrieved, &trusted).unwrap();
    }

    struct BrokenSms;
    impl SmsAdapter for BrokenSms {
        fn send(&self, _: SmsMessage) -> Result<(), String> {
            Err("simulated outage".into())
        }
    }

    #[tokio::test]
    async fn sms_failure_does_not_remove_valid_payment_record() {
        let store = Store::in_memory().await.unwrap();
        let provider = SimulatedProvider::demo();
        let signer = ReceiptSigner::demo();
        let signed = store
            .ingest(
                signed_event(&provider, "sms-outage-tx"),
                &provider,
                &signer,
                &BrokenSms,
            )
            .await
            .unwrap();
        assert_eq!(store.record_count().await.unwrap(), 1);
        assert_eq!(
            store
                .by_id_for_payer(&signed.receipt.receipt_id, "payer-a")
                .await
                .unwrap()
                .receipt
                .receipt_id,
            signed.receipt.receipt_id
        );
    }

    #[tokio::test]
    async fn closed_database_returns_a_storage_error() {
        let store = Store::in_memory().await.unwrap();
        store.close().await;
        assert!(matches!(
            store.record_count().await,
            Err(ZkPayError::Storage(_))
        ));
    }

    #[tokio::test]
    async fn sqlite_file_keeps_receipt_after_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("payments.sqlite3");
        let path = path.to_str().unwrap();
        let provider = SimulatedProvider::demo();
        let signer = ReceiptSigner::demo();
        let sms = MockSms::default();
        let store = Store::open(path).await.unwrap();
        let signed = store
            .ingest(
                signed_event(&provider, "durable-tx"),
                &provider,
                &signer,
                &sms,
            )
            .await
            .unwrap();
        store.close().await;
        let reopened = Store::open(path).await.unwrap();
        assert_eq!(
            reopened
                .by_id_for_payer(&signed.receipt.receipt_id, "payer-a")
                .await
                .unwrap()
                .receipt,
            signed.receipt
        );
    }

    #[tokio::test]
    async fn concurrent_replay_can_commit_only_once() {
        let store = Store::in_memory().await.unwrap();
        let provider = SimulatedProvider::demo();
        let signer = ReceiptSigner::demo();
        let sms = MockSms::default();
        let event = signed_event(&provider, "race-tx");
        let (first, second) = tokio::join!(
            store.ingest(event.clone(), &provider, &signer, &sms),
            store.ingest(event, &provider, &signer, &sms),
        );
        let successes = [first, second].into_iter().filter(Result::is_ok).count();
        assert_eq!(successes, 1);
        assert_eq!(store.record_count().await.unwrap(), 1);
        assert_eq!(sms.messages().len(), 1);
    }
}
