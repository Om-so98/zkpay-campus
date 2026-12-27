use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::Mutex;

use crate::{ZkPayError, receipt::SignedReceipt, storage::Store};

pub const PLACEHOLDER_CODE: &str = "*XXX#";
const MAX_SESSIONS: usize = 4096;
const MAX_INPUT_CHARS: usize = 64;
const MAX_SESSION_INPUTS: u8 = 12;

#[derive(Debug, Clone)]
enum State {
    Menu,
    AwaitReference,
}

#[derive(Debug, Clone)]
struct Session {
    user: String,
    state: State,
    touched: Instant,
    input_count: u8,
}

#[derive(Clone)]
pub struct UssdService {
    store: Store,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    ttl: Duration,
}

impl UssdService {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            ttl: Duration::from_secs(180),
        }
    }

    pub async fn start(&self, session_id: &str, user: &str) -> Result<String, ZkPayError> {
        validate_input(session_id)?;
        validate_input(user)?;
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, session| session.touched.elapsed() <= self.ttl);
        if sessions.len() >= MAX_SESSIONS && !sessions.contains_key(session_id) {
            return Ok("END Service busy. Try again later.".into());
        }
        sessions.insert(
            session_id.into(),
            Session {
                user: user.into(),
                state: State::Menu,
                touched: Instant::now(),
                input_count: 0,
            },
        );
        Ok(
            "CON ZKPay\n1. Check latest payment\n2. Retrieve receipt\n3. Verify reference\n4. Exit"
                .into(),
        )
    }

    pub async fn input(
        &self,
        session_id: &str,
        user: &str,
        input: &str,
    ) -> Result<String, ZkPayError> {
        validate_input(input)?;
        let state = {
            let mut sessions = self.sessions.lock().await;
            let session = sessions
                .get_mut(session_id)
                .ok_or(ZkPayError::SessionUnavailable)?;
            if session.touched.elapsed() > self.ttl {
                sessions.remove(session_id);
                return Err(ZkPayError::SessionUnavailable);
            }
            if session.user != user {
                return Err(ZkPayError::Unauthorized);
            }
            session.input_count = session.input_count.saturating_add(1);
            if session.input_count > MAX_SESSION_INPUTS {
                sessions.remove(session_id);
                return Ok("END Session limit reached. Start again.".into());
            }
            session.touched = Instant::now();
            session.state.clone()
        };
        match state {
            State::AwaitReference => {
                let signed = self.store.by_id_for_payer(input, user).await?;
                let mut sessions = self.sessions.lock().await;
                if let Some(session) = sessions.get_mut(session_id) { session.state = State::Menu; }
                Ok(format_receipt(&signed))
            }
            State::Menu => match input {
                "1" => Ok(format_receipt(&self.store.latest_for_payer(user).await?)),
                "2" | "3" => {
                    let mut sessions = self.sessions.lock().await;
                    if let Some(session) = sessions.get_mut(session_id) { session.state = State::AwaitReference; }
                    Ok(if input == "2" { "CON Enter your ZKPay receipt reference:" } else { "CON Enter the reference to verify:" }.into())
                }
                "4" => { self.sessions.lock().await.remove(session_id); Ok("END Thank you.".into()) },
                _ => Ok("CON Invalid selection.\n1. Check latest payment\n2. Retrieve receipt\n3. Verify reference\n4. Exit".into()),
            },
        }
    }
}

fn validate_input(input: &str) -> Result<(), ZkPayError> {
    if input.is_empty()
        || input.chars().count() > MAX_INPUT_CHARS
        || input.chars().any(char::is_control)
    {
        return Err(ZkPayError::InvalidEvent("invalid USSD input".into()));
    }
    Ok(())
}

fn format_receipt(signed: &SignedReceipt) -> String {
    let r = &signed.receipt;
    format!(
        "END {}\n{} {}.{:02}\nRecipient: {}\nStatus: Successful",
        r.receipt_id,
        r.currency,
        r.amount_minor / 100,
        r.amount_minor % 100,
        crate::sms::sanitize_recipient_name(&r.recipient_name, 32)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        payment::{PaymentEvent, PaymentProvider, PaymentStatus, SimulatedProvider},
        receipt::ReceiptSigner,
        sms::MockSms,
    };
    use chrono::Utc;

    #[tokio::test]
    async fn session_is_bound_to_user_and_expires() {
        let store = Store::in_memory().await.unwrap();
        let service = UssdService::new(store);
        service.start("session-a", "payer-a").await.unwrap();
        assert!(matches!(
            service.input("session-a", "payer-b", "1").await,
            Err(ZkPayError::Unauthorized)
        ));
        service
            .sessions
            .lock()
            .await
            .get_mut("session-a")
            .unwrap()
            .touched = Instant::now() - Duration::from_secs(181);
        assert!(matches!(
            service.input("session-a", "payer-a", "1").await,
            Err(ZkPayError::SessionUnavailable)
        ));
    }

    #[tokio::test]
    async fn reference_menu_retrieves_only_for_the_bound_payer() {
        let store = Store::in_memory().await.unwrap();
        let provider = SimulatedProvider::demo();
        let signed_event = provider
            .authenticate(PaymentEvent {
                provider: provider.provider_id().into(),
                provider_reference: "ussd-tx".into(),
                sender_id: "payer-a".into(),
                recipient_id: "merchant".into(),
                recipient_name: "Shop".into(),
                amount_minor: 12000,
                currency: "KES".into(),
                paid_at: Utc::now(),
                status: PaymentStatus::Successful,
            })
            .unwrap();
        let signer = ReceiptSigner::demo();
        let receipt = store
            .ingest(signed_event, &provider, &signer, &MockSms::default())
            .await
            .unwrap();
        let service = UssdService::new(store);
        service.start("payer-a-session", "payer-a").await.unwrap();
        assert!(
            service
                .input("payer-a-session", "payer-a", "3")
                .await
                .unwrap()
                .starts_with("CON Enter")
        );
        let response = service
            .input("payer-a-session", "payer-a", &receipt.receipt.receipt_id)
            .await
            .unwrap();
        assert!(response.contains("KES 120.00"));
        assert!(
            service
                .start("payer-b-session", "payer-b")
                .await
                .unwrap()
                .starts_with("CON")
        );
        service
            .input("payer-b-session", "payer-b", "2")
            .await
            .unwrap();
        assert!(matches!(
            service
                .input("payer-b-session", "payer-b", &receipt.receipt.receipt_id)
                .await,
            Err(ZkPayError::NotFound)
        ));
    }

    #[tokio::test]
    async fn malformed_input_is_rejected() {
        let service = UssdService::new(Store::in_memory().await.unwrap());
        service.start("session-a", "payer-a").await.unwrap();
        assert!(matches!(
            service.input("session-a", "payer-a", "1\n2").await,
            Err(ZkPayError::InvalidEvent(_))
        ));
        assert!(matches!(
            service.input("session-a", "payer-a", &"x".repeat(65)).await,
            Err(ZkPayError::InvalidEvent(_))
        ));
    }
}
