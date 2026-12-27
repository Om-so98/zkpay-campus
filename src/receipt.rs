use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ZkPayError, payment::PaymentEvent};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Receipt {
    pub receipt_id: String,
    pub provider_reference: String,
    pub payer_id: String,
    pub recipient_id: String,
    pub recipient_name: String,
    pub amount_minor: u64,
    pub currency: String,
    pub paid_at: DateTime<Utc>,
    pub status: String,
    pub signing_key_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedReceipt {
    pub receipt: Receipt,
    pub signature: String,
}

pub struct ReceiptSigner {
    key_id: String,
    key: SigningKey,
}

impl ReceiptSigner {
    /// Fixed demo key only. Production must load keys from a managed secret store.
    pub fn demo() -> Self {
        Self::new("zkpay-demo-key-1", [73; 32])
    }
    pub fn new(key_id: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            key: SigningKey::from_bytes(&seed),
        }
    }
    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub(crate) fn issue(&self, event: &PaymentEvent) -> Result<SignedReceipt, ZkPayError> {
        let mut receipt = Receipt {
            receipt_id: String::new(),
            provider_reference: event.provider_reference.clone(),
            payer_id: event.sender_id.clone(),
            recipient_id: event.recipient_id.clone(),
            recipient_name: event.recipient_name.clone(),
            amount_minor: event.amount_minor,
            currency: event.currency.clone(),
            paid_at: event.paid_at,
            status: "successful".into(),
            signing_key_id: self.key_id.clone(),
        };
        let id_input = serde_json::to_vec(&receipt)?;
        receipt.receipt_id = format!(
            "ZKP-{}",
            hex::encode(&Sha256::digest(id_input)[..16]).to_uppercase()
        );
        let signature = self.key.sign(&serde_json::to_vec(&receipt)?);
        Ok(SignedReceipt {
            receipt,
            signature: hex::encode(signature.to_bytes()),
        })
    }
}

pub fn verify(
    signed: &SignedReceipt,
    trusted_keys: &std::collections::HashMap<String, VerifyingKey>,
) -> Result<(), ZkPayError> {
    let key = trusted_keys
        .get(&signed.receipt.signing_key_id)
        .ok_or(ZkPayError::UnknownSigningKey)?;
    let sig_bytes =
        hex::decode(&signed.signature).map_err(|_| ZkPayError::InvalidReceiptSignature)?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| ZkPayError::InvalidReceiptSignature)?;
    key.verify(&serde_json::to_vec(&signed.receipt)?, &signature)
        .map_err(|_| ZkPayError::InvalidReceiptSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payment::PaymentStatus;
    use std::collections::HashMap;

    #[test]
    fn detects_changed_receipt_and_unknown_key() {
        let event = PaymentEvent {
            provider: "local-simulator".into(),
            provider_reference: "x".into(),
            sender_id: "p".into(),
            recipient_id: "r".into(),
            recipient_name: "Shop".into(),
            amount_minor: 10,
            currency: "KES".into(),
            paid_at: Utc::now(),
            status: PaymentStatus::Successful,
        };
        let signer = ReceiptSigner::demo();
        let signed = signer.issue(&event).unwrap();
        let mut keys = HashMap::new();
        keys.insert("zkpay-demo-key-1".into(), signer.public_key());
        verify(&signed, &keys).unwrap();
        let mut altered = signed.clone();
        altered.receipt.recipient_id = "attacker".into();
        assert!(matches!(
            verify(&altered, &keys),
            Err(ZkPayError::InvalidReceiptSignature)
        ));
        assert!(matches!(
            verify(&signed, &HashMap::new()),
            Err(ZkPayError::UnknownSigningKey)
        ));
    }
}
