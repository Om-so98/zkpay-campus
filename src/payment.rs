use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::ZkPayError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaymentEvent {
    pub provider: String,
    pub provider_reference: String,
    pub sender_id: String,
    pub recipient_id: String,
    pub recipient_name: String,
    pub amount_minor: u64,
    pub currency: String,
    pub paid_at: DateTime<Utc>,
    pub status: PaymentStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Successful,
    Pending,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedPaymentEvent {
    pub event: PaymentEvent,
    pub provider_key_id: String,
    pub evidence: String,
}

pub trait PaymentProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    fn verify(&self, authenticated: &AuthenticatedPaymentEvent) -> Result<(), ZkPayError>;
}

/// Local-only provider whose private key is a fixed test/demo key.
pub struct SimulatedProvider {
    key_id: String,
    signing_key: SigningKey,
}

impl SimulatedProvider {
    pub fn demo() -> Self {
        Self::new("sim-provider-key-1", [41; 32])
    }

    pub fn new(key_id: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn authenticate(
        &self,
        event: PaymentEvent,
    ) -> Result<AuthenticatedPaymentEvent, ZkPayError> {
        validate_event(&event)?;
        let bytes = canonical_event_bytes(&event)?;
        Ok(AuthenticatedPaymentEvent {
            event,
            provider_key_id: self.key_id.clone(),
            evidence: hex::encode(self.signing_key.sign(&bytes).to_bytes()),
        })
    }
}

impl PaymentProvider for SimulatedProvider {
    fn provider_id(&self) -> &str {
        "local-simulator"
    }

    fn verify(&self, authenticated: &AuthenticatedPaymentEvent) -> Result<(), ZkPayError> {
        if authenticated.event.provider != self.provider_id()
            || authenticated.provider_key_id != self.key_id
        {
            return Err(ZkPayError::ProviderAuthentication);
        }
        validate_event(&authenticated.event)?;
        let raw =
            hex::decode(&authenticated.evidence).map_err(|_| ZkPayError::ProviderAuthentication)?;
        let signature =
            Signature::from_slice(&raw).map_err(|_| ZkPayError::ProviderAuthentication)?;
        self.public_key()
            .verify(&canonical_event_bytes(&authenticated.event)?, &signature)
            .map_err(|_| ZkPayError::ProviderAuthentication)
    }
}

pub fn canonical_event_bytes(event: &PaymentEvent) -> Result<Vec<u8>, ZkPayError> {
    Ok(serde_json::to_vec(event)?)
}

pub fn validate_event(event: &PaymentEvent) -> Result<(), ZkPayError> {
    if event.provider.trim().is_empty()
        || event.provider_reference.trim().is_empty()
        || event.sender_id.trim().is_empty()
        || event.recipient_id.trim().is_empty()
        || event.recipient_name.trim().is_empty()
    {
        return Err(ZkPayError::InvalidEvent(
            "required fields must not be blank".into(),
        ));
    }
    if event.provider_reference.len() > 128
        || event.sender_id.len() > 128
        || event.recipient_id.len() > 128
        || event.recipient_name.chars().count() > 80
    {
        return Err(ZkPayError::InvalidEvent(
            "field exceeds its size limit".into(),
        ));
    }
    if event.amount_minor == 0 || event.amount_minor > 100_000_000_000 {
        return Err(ZkPayError::InvalidEvent(
            "amount is outside the allowed range".into(),
        ));
    }
    if !matches!(event.currency.as_str(), "KES" | "USD") {
        return Err(ZkPayError::InvalidEvent("currency is not supported".into()));
    }
    if event.status != PaymentStatus::Successful {
        return Err(ZkPayError::InvalidEvent(
            "only successful payments produce receipts".into(),
        ));
    }
    if event.paid_at > Utc::now() || event.paid_at.timestamp() < 0 {
        return Err(ZkPayError::InvalidEvent(
            "payment timestamp is invalid".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PaymentEvent {
        PaymentEvent {
            provider: "local-simulator".into(),
            provider_reference: "tx-1".into(),
            sender_id: "payer-1".into(),
            recipient_id: "merchant-1".into(),
            recipient_name: "Cafe".into(),
            amount_minor: 50000,
            currency: "KES".into(),
            paid_at: Utc::now(),
            status: PaymentStatus::Successful,
        }
    }

    #[test]
    fn provider_authentication_detects_tampering() {
        let provider = SimulatedProvider::demo();
        let mut event = provider.authenticate(sample()).unwrap();
        event.event.amount_minor += 1;
        assert!(matches!(
            provider.verify(&event),
            Err(ZkPayError::ProviderAuthentication)
        ));
    }

    #[test]
    fn rejects_zero_amount_and_unsupported_currency() {
        let mut event = sample();
        event.amount_minor = 0;
        assert!(validate_event(&event).is_err());
        event.amount_minor = 100;
        event.currency = "XYZ".into();
        assert!(validate_event(&event).is_err());
    }
}
