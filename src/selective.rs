use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::payment::{AuthenticatedPaymentEvent, PaymentProvider, PaymentStatus};

pub const DOMAIN_TAG: &str = "ZKPay:SelectiveReceipt:v1";
pub const VERSION: u16 = 1;
pub const SALT_LENGTH: usize = 16;
pub const MAX_PRESENTATION_BYTES: usize = 32 * 1024;
pub const MAX_FIELD_VALUE_BYTES: usize = 1024;
pub const TRUSTED_KEYS_FILE: &str = "zkpay-trusted-keys.json";

const FIELD_NAMES: [&str; 10] = [
    "amount",
    "currency",
    "payer_name",
    "payer_phone",
    "payment_note",
    "recipient",
    "status",
    "timestamp",
    "transaction_id",
    "account_balance",
];
pub const REQUIRED_DISCLOSURE_FIELDS: [&str; 6] = [
    "amount",
    "currency",
    "recipient",
    "timestamp",
    "status",
    "transaction_id",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldCommitment {
    pub name: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealedField {
    pub name: String,
    pub value: String,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitmentEnvelope {
    pub version: u16,
    pub domain: String,
    pub key_id: String,
    pub commitments: Vec<FieldCommitment>,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    pub envelope: CommitmentEnvelope,
    pub revealed: Vec<RevealedField>,
}

#[derive(Debug, Clone)]
pub struct IssuedReceipt {
    envelope: CommitmentEnvelope,
    openings: BTreeMap<String, RevealedField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPresentation {
    pub revealed: Vec<(String, String)>,
}

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("presentation exceeds the size limit")]
    TooLarge,
    #[error("malformed presentation")]
    Malformed,
    #[error("unknown signing key")]
    UnknownKey,
    #[error("invalid issuer signature")]
    InvalidSignature,
    #[error("missing required field")]
    MissingRequiredField,
    #[error("duplicate field name")]
    DuplicateField,
    #[error("unknown field name")]
    UnknownField,
    #[error("invalid field commitment")]
    InvalidCommitment,
    #[error("payment status is not successful")]
    NonSuccessfulStatus,
    #[error("transaction ID was already verified")]
    Replay,
    #[error("storage failure")]
    Storage,
    #[error("provider evidence was not authenticated")]
    InvalidProviderEvidence,
    #[error("secure operating-system randomness unavailable")]
    RandomnessUnavailable,
}

impl VerifyError {
    pub fn safe_reason(&self) -> &'static str {
        match self {
            Self::TooLarge => "presentation too large",
            Self::Malformed => "malformed presentation",
            Self::UnknownKey => "unknown signing key",
            Self::InvalidSignature => "invalid signature",
            Self::MissingRequiredField => "required field missing",
            Self::DuplicateField => "duplicate field",
            Self::UnknownField => "unknown field",
            Self::InvalidCommitment => "field commitment mismatch",
            Self::NonSuccessfulStatus => "payment is not successful",
            Self::Replay => "transaction ID already used",
            Self::Storage => "verification storage unavailable",
            Self::InvalidProviderEvidence => "payment evidence not authenticated",
            Self::RandomnessUnavailable => "secure randomness unavailable",
        }
    }
}

pub struct ReceiptIssuer {
    key_id: String,
    signing_key: SigningKey,
}

impl ReceiptIssuer {
    pub fn generate_from_os(key_id: impl Into<String>) -> Result<Self, VerifyError> {
        let mut seed = os_random::<32>()?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Ok(Self::new(key_id, signing_key))
    }

    pub fn new(key_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            key_id: key_id.into(),
            signing_key,
        }
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    fn issue_fields(&self, fields: BTreeMap<String, String>) -> Result<IssuedReceipt, VerifyError> {
        let mut openings = BTreeMap::new();
        for (name, value) in fields {
            validate_name(&name)?;
            validate_value(&name, &value)?;
            if openings.contains_key(&name) {
                return Err(VerifyError::DuplicateField);
            }
            let salt = os_salt()?;
            openings.insert(
                name.clone(),
                RevealedField {
                    name,
                    value,
                    salt: hex::encode(salt),
                },
            );
        }
        validate_required_openings(&openings)?;
        if openings.get("status").map(|f| f.value.as_str()) != Some("successful") {
            return Err(VerifyError::NonSuccessfulStatus);
        }
        self.issue_openings(openings)
    }

    pub fn issue_authenticated_payment(
        &self,
        authenticated: &AuthenticatedPaymentEvent,
        provider: &dyn PaymentProvider,
    ) -> Result<IssuedReceipt, VerifyError> {
        self.issue_authenticated_payment_with_optional_fields(
            authenticated,
            provider,
            BTreeMap::new(),
        )
    }

    pub fn issue_authenticated_payment_with_optional_fields(
        &self,
        authenticated: &AuthenticatedPaymentEvent,
        provider: &dyn PaymentProvider,
        optional_fields: BTreeMap<String, String>,
    ) -> Result<IssuedReceipt, VerifyError> {
        provider
            .verify(authenticated)
            .map_err(|_| VerifyError::InvalidProviderEvidence)?;
        let event = &authenticated.event;
        if event.status != PaymentStatus::Successful {
            return Err(VerifyError::NonSuccessfulStatus);
        }
        let mut fields = BTreeMap::from([
            ("amount".to_owned(), event.amount_minor.to_string()),
            ("currency".to_owned(), event.currency.clone()),
            ("recipient".to_owned(), event.recipient_id.clone()),
            (
                "timestamp".to_owned(),
                event
                    .paid_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            ),
            ("status".to_owned(), "successful".to_owned()),
            (
                "transaction_id".to_owned(),
                event.provider_reference.clone(),
            ),
        ]);
        for (name, value) in optional_fields {
            if !matches!(
                name.as_str(),
                "payer_name" | "payer_phone" | "account_balance" | "payment_note"
            ) {
                return Err(VerifyError::UnknownField);
            }
            if fields.insert(name, value).is_some() {
                return Err(VerifyError::DuplicateField);
            }
        }
        self.issue_fields(fields)
    }

    fn issue_openings(
        &self,
        openings: BTreeMap<String, RevealedField>,
    ) -> Result<IssuedReceipt, VerifyError> {
        let commitments = openings
            .values()
            .map(|field| {
                Ok(FieldCommitment {
                    name: field.name.clone(),
                    digest: hex::encode(commitment_digest(field)?),
                })
            })
            .collect::<Result<Vec<_>, VerifyError>>()?;
        let mut envelope = CommitmentEnvelope {
            version: VERSION,
            domain: DOMAIN_TAG.to_owned(),
            key_id: self.key_id.clone(),
            commitments,
            signature: String::new(),
        };
        envelope.signature =
            hex::encode(self.signing_key.sign(&signing_bytes(&envelope)?).to_bytes());
        Ok(IssuedReceipt { envelope, openings })
    }
}

impl IssuedReceipt {
    pub fn present(&self, reveal: &[&str]) -> Result<Presentation, VerifyError> {
        let mut names = HashSet::new();
        let mut revealed = Vec::with_capacity(reveal.len());
        for name in reveal {
            validate_name(name)?;
            if !names.insert(*name) {
                return Err(VerifyError::DuplicateField);
            }
            revealed.push(
                self.openings
                    .get(*name)
                    .cloned()
                    .ok_or(VerifyError::UnknownField)?,
            );
        }
        Ok(Presentation {
            envelope: self.envelope.clone(),
            revealed,
        })
    }
}

pub fn verify(
    presentation: &Presentation,
    trusted_keys: &HashMap<String, VerifyingKey>,
) -> Result<VerifiedPresentation, VerifyError> {
    let envelope = &presentation.envelope;
    if envelope.version != VERSION || envelope.domain != DOMAIN_TAG || envelope.key_id.is_empty() {
        return Err(VerifyError::Malformed);
    }
    if envelope.commitments.is_empty() || envelope.commitments.len() > FIELD_NAMES.len() {
        return Err(VerifyError::Malformed);
    }
    let key = trusted_keys
        .get(&envelope.key_id)
        .ok_or(VerifyError::UnknownKey)?;
    let sig_bytes = hex::decode(&envelope.signature).map_err(|_| VerifyError::InvalidSignature)?;
    let signature = Signature::from_slice(&sig_bytes).map_err(|_| VerifyError::InvalidSignature)?;
    key.verify_strict(&signing_bytes(envelope)?, &signature)
        .map_err(|_| VerifyError::InvalidSignature)?;

    let mut commitment_names = HashSet::new();
    let mut prior_name: Option<&str> = None;
    for commitment in &envelope.commitments {
        validate_name(&commitment.name)?;
        if !commitment_names.insert(commitment.name.as_str()) {
            return Err(VerifyError::DuplicateField);
        }
        if prior_name.is_some_and(|prior| prior >= commitment.name.as_str()) {
            return Err(VerifyError::Malformed);
        }
        prior_name = Some(&commitment.name);
        let digest = hex::decode(&commitment.digest).map_err(|_| VerifyError::Malformed)?;
        if digest.len() != 32 {
            return Err(VerifyError::Malformed);
        }
    }

    let mut revealed_names = HashSet::new();
    let mut fields = BTreeMap::new();
    for field in &presentation.revealed {
        validate_name(&field.name)?;
        validate_value(&field.name, &field.value)?;
        if !revealed_names.insert(field.name.as_str()) {
            return Err(VerifyError::DuplicateField);
        }
        let commitment = envelope
            .commitments
            .iter()
            .find(|item| item.name == field.name)
            .ok_or(VerifyError::InvalidCommitment)?;
        let salt = hex::decode(&field.salt).map_err(|_| VerifyError::Malformed)?;
        if salt.len() != SALT_LENGTH || hex::encode(commitment_digest(field)?) != commitment.digest
        {
            return Err(VerifyError::InvalidCommitment);
        }
        fields.insert(field.name.clone(), field.value.clone());
    }

    for required in REQUIRED_DISCLOSURE_FIELDS {
        if !fields.contains_key(required) {
            return Err(VerifyError::MissingRequiredField);
        }
    }
    if fields.get("status").map(String::as_str) != Some("successful") {
        return Err(VerifyError::NonSuccessfulStatus);
    }
    Ok(VerifiedPresentation {
        revealed: fields.into_iter().collect(),
    })
}

pub fn parse_presentation(bytes: &[u8]) -> Result<Presentation, VerifyError> {
    if bytes.len() > MAX_PRESENTATION_BYTES {
        return Err(VerifyError::TooLarge);
    }
    serde_json::from_slice(bytes).map_err(|_| VerifyError::Malformed)
}

pub fn read_presentation(path: &Path) -> Result<Presentation, VerifyError> {
    let file = File::open(path).map_err(|_| VerifyError::Malformed)?;
    let mut bytes = Vec::new();
    file.take((MAX_PRESENTATION_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| VerifyError::Malformed)?;
    parse_presentation(&bytes)
}

pub fn load_trusted_keys(path: &Path) -> Result<HashMap<String, VerifyingKey>, VerifyError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        keys: BTreeMap<String, String>,
    }

    let file = File::open(path).map_err(|_| VerifyError::UnknownKey)?;
    let mut bytes = Vec::new();
    file.take((16 * 1024 + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| VerifyError::Malformed)?;
    if bytes.len() > 16 * 1024 {
        return Err(VerifyError::TooLarge);
    }
    let config: Config = serde_json::from_slice(&bytes).map_err(|_| VerifyError::Malformed)?;
    let mut trusted = HashMap::new();
    for (key_id, encoded) in config.keys {
        if key_id.is_empty() || key_id.len() > 128 {
            return Err(VerifyError::Malformed);
        }
        let raw = hex::decode(encoded).map_err(|_| VerifyError::Malformed)?;
        let raw: [u8; 32] = raw.try_into().map_err(|_| VerifyError::Malformed)?;
        trusted.insert(
            key_id,
            VerifyingKey::from_bytes(&raw).map_err(|_| VerifyError::Malformed)?,
        );
    }
    Ok(trusted)
}

pub fn format_valid_output(verified: &VerifiedPresentation) -> String {
    let mut output = String::from("VALID\n");
    for (name, value) in &verified.revealed {
        output.push_str(name);
        output.push_str(": ");
        output.push_str(&safe_display(value));
        output.push('\n');
    }
    output
}

pub fn format_invalid_output(error: &VerifyError) -> String {
    format!("INVALID: {}", error.safe_reason())
}

fn safe_display(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(256)
        .collect()
}

fn validate_name(name: &str) -> Result<(), VerifyError> {
    if FIELD_NAMES.contains(&name) {
        Ok(())
    } else if name.is_empty() || name.len() > 64 {
        Err(VerifyError::Malformed)
    } else {
        Err(VerifyError::UnknownField)
    }
}

fn validate_value(name: &str, value: &str) -> Result<(), VerifyError> {
    if value.is_empty()
        || value.len() > MAX_FIELD_VALUE_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(VerifyError::Malformed);
    }
    match name {
        "amount" => {
            let amount = value.parse::<u64>().map_err(|_| VerifyError::Malformed)?;
            if amount == 0 {
                return Err(VerifyError::Malformed);
            }
        }
        "account_balance" => {
            value.parse::<u64>().map_err(|_| VerifyError::Malformed)?;
        }
        "currency" if !matches!(value, "KES" | "USD") => {
            return Err(VerifyError::Malformed);
        }
        "timestamp" => {
            chrono::DateTime::parse_from_rfc3339(value).map_err(|_| VerifyError::Malformed)?;
        }
        "transaction_id" if value.len() > 128 => return Err(VerifyError::Malformed),
        "status" if value != "successful" && value != "pending" && value != "failed" => {
            return Err(VerifyError::Malformed);
        }
        _ => {}
    }
    Ok(())
}

fn validate_required_openings(
    openings: &BTreeMap<String, RevealedField>,
) -> Result<(), VerifyError> {
    for required in REQUIRED_DISCLOSURE_FIELDS {
        if !openings.contains_key(required) {
            return Err(VerifyError::MissingRequiredField);
        }
    }
    Ok(())
}

fn commitment_digest(field: &RevealedField) -> Result<[u8; 32], VerifyError> {
    let salt = hex::decode(&field.salt).map_err(|_| VerifyError::Malformed)?;
    if salt.len() != SALT_LENGTH {
        return Err(VerifyError::Malformed);
    }
    let mut hash = Sha256::new();
    for part in [
        salt.as_slice(),
        field.name.as_bytes(),
        field.value.as_bytes(),
    ] {
        let length = u32::try_from(part.len()).map_err(|_| VerifyError::Malformed)?;
        hash.update(length.to_be_bytes());
        hash.update(part);
    }
    Ok(hash.finalize().into())
}

fn signing_bytes(envelope: &CommitmentEnvelope) -> Result<Vec<u8>, VerifyError> {
    let mut bytes = Vec::new();
    append_part(&mut bytes, DOMAIN_TAG.as_bytes())?;
    append_part(&mut bytes, &VERSION.to_be_bytes())?;
    append_part(&mut bytes, envelope.key_id.as_bytes())?;
    let count = u32::try_from(envelope.commitments.len()).map_err(|_| VerifyError::Malformed)?;
    bytes.extend_from_slice(&count.to_be_bytes());
    for commitment in &envelope.commitments {
        append_part(&mut bytes, commitment.name.as_bytes())?;
        let digest = hex::decode(&commitment.digest).map_err(|_| VerifyError::Malformed)?;
        if digest.len() != 32 {
            return Err(VerifyError::Malformed);
        }
        append_part(&mut bytes, &digest)?;
    }
    Ok(bytes)
}

fn append_part(bytes: &mut Vec<u8>, part: &[u8]) -> Result<(), VerifyError> {
    let length = u32::try_from(part.len()).map_err(|_| VerifyError::Malformed)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(part);
    Ok(())
}

fn os_salt() -> Result<[u8; SALT_LENGTH], VerifyError> {
    os_random::<SALT_LENGTH>()
}

fn os_random<const N: usize>() -> Result<[u8; N], VerifyError> {
    #[cfg(unix)]
    {
        let mut bytes = [0u8; N];
        File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut bytes))
            .map_err(|_| VerifyError::RandomnessUnavailable)?;
        Ok(bytes)
    }
    #[cfg(not(unix))]
    {
        Err(VerifyError::RandomnessUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payment::{PaymentEvent, SimulatedProvider};

    fn openings(status: &str, include_hidden: bool) -> BTreeMap<String, RevealedField> {
        let mut fields = vec![
            ("amount", "50000"),
            ("currency", "KES"),
            ("recipient", "merchant-demo"),
            ("timestamp", "2026-12-28T11:30:00Z"),
            ("status", status),
            ("transaction_id", "tx-demo-001"),
        ];
        if include_hidden {
            fields.extend([
                ("payer_name", "hidden_payer_synthetic_9191"),
                ("payer_phone", "0000009292"),
                ("account_balance", "939300"),
                ("payment_note", "synthetic_hidden_note_9494"),
            ]);
        }
        fields
            .into_iter()
            .enumerate()
            .map(|(index, (name, value))| {
                let salt = [u8::try_from(index + 1).unwrap(); SALT_LENGTH];
                (
                    name.to_owned(),
                    RevealedField {
                        name: name.to_owned(),
                        value: value.to_owned(),
                        salt: hex::encode(salt),
                    },
                )
            })
            .collect()
    }

    fn fixture(
        status: &str,
        include_hidden: bool,
    ) -> (IssuedReceipt, Presentation, HashMap<String, VerifyingKey>) {
        let signer = SigningKey::from_bytes(&[81; 32]);
        let key_id = "local-demo-issuer";
        let issuer = ReceiptIssuer::new(key_id, signer.clone());
        let issued = issuer
            .issue_openings(openings(status, include_hidden))
            .unwrap();
        let presentation = issued.present(&REQUIRED_DISCLOSURE_FIELDS).unwrap();
        let mut trusted = HashMap::new();
        trusted.insert(key_id.into(), signer.verifying_key());
        (issued, presentation, trusted)
    }

    #[test]
    fn verifies_valid_selective_presentation() {
        let (_, presentation, trusted) = fixture("successful", true);
        let verified = verify(&presentation, &trusted).unwrap();
        assert_eq!(verified.revealed.len(), REQUIRED_DISCLOSURE_FIELDS.len());
    }

    #[test]
    fn selective_issuer_requires_authenticated_provider_evidence() {
        let provider = SimulatedProvider::demo();
        let issuer = ReceiptIssuer::new("local-demo-issuer", SigningKey::from_bytes(&[84; 32]));
        let authenticated = provider
            .authenticate(PaymentEvent {
                provider: "local-simulator".into(),
                provider_reference: "provider-tx-1".into(),
                sender_id: "synthetic-payer".into(),
                recipient_id: "synthetic-merchant".into(),
                recipient_name: "Synthetic Merchant".into(),
                amount_minor: 50000,
                currency: "KES".into(),
                paid_at: chrono::Utc::now(),
                status: PaymentStatus::Successful,
            })
            .unwrap();
        let issued = issuer
            .issue_authenticated_payment_with_optional_fields(
                &authenticated,
                &provider,
                BTreeMap::from([
                    ("payer_name".into(), "Synthetic Payer".into()),
                    ("payer_phone".into(), "0000000000".into()),
                    ("account_balance".into(), "900000".into()),
                    ("payment_note".into(), "synthetic note".into()),
                ]),
            )
            .unwrap();
        assert!(
            issued.openings.values().all(|field| {
                hex::decode(&field.salt).is_ok_and(|salt| salt.len() == SALT_LENGTH)
            })
        );
        let presentation = issued.present(&REQUIRED_DISCLOSURE_FIELDS).unwrap();
        assert!(
            verify(
                &presentation,
                &HashMap::from([(
                    "local-demo-issuer".into(),
                    issuer.signing_key.verifying_key()
                )])
            )
            .is_ok()
        );

        let mut forged = authenticated;
        forged.event.amount_minor += 1;
        assert!(matches!(
            issuer.issue_authenticated_payment(&forged, &provider),
            Err(VerifyError::InvalidProviderEvidence)
        ));
    }

    #[test]
    fn rejects_altered_value_and_wrong_salt() {
        let (_, mut presentation, trusted) = fixture("successful", false);
        presentation
            .revealed
            .iter_mut()
            .find(|field| field.name == "amount")
            .unwrap()
            .value = "60000".into();
        assert!(matches!(
            verify(&presentation, &trusted),
            Err(VerifyError::InvalidCommitment)
        ));

        let (_, mut presentation, trusted) = fixture("successful", false);
        presentation
            .revealed
            .iter_mut()
            .find(|field| field.name == "amount")
            .unwrap()
            .salt = hex::encode([0xff; SALT_LENGTH]);
        assert!(matches!(
            verify(&presentation, &trusted),
            Err(VerifyError::InvalidCommitment)
        ));
    }

    #[test]
    fn rejects_forged_signature_and_unknown_key() {
        let (_, mut presentation, trusted) = fixture("successful", false);
        presentation.envelope.signature = hex::encode([0u8; 64]);
        assert!(matches!(
            verify(&presentation, &trusted),
            Err(VerifyError::InvalidSignature)
        ));

        let (_, presentation, _) = fixture("successful", false);
        assert!(matches!(
            verify(&presentation, &HashMap::new()),
            Err(VerifyError::UnknownKey)
        ));
    }

    #[test]
    fn rejects_missing_duplicate_and_unknown_fields() {
        let (_, mut missing, trusted) = fixture("successful", false);
        missing.revealed.retain(|field| field.name != "currency");
        assert!(matches!(
            verify(&missing, &trusted),
            Err(VerifyError::MissingRequiredField)
        ));

        let (_, mut duplicate, trusted) = fixture("successful", false);
        duplicate.revealed.push(duplicate.revealed[0].clone());
        assert!(matches!(
            verify(&duplicate, &trusted),
            Err(VerifyError::DuplicateField)
        ));

        let (_, mut unknown, trusted) = fixture("successful", false);
        unknown.revealed.push(RevealedField {
            name: "mystery".into(),
            value: "value".into(),
            salt: hex::encode([4; SALT_LENGTH]),
        });
        assert!(matches!(
            verify(&unknown, &trusted),
            Err(VerifyError::UnknownField)
        ));
    }

    #[test]
    fn rejects_non_successful_status() {
        let (_, presentation, trusted) = fixture("failed", false);
        assert!(matches!(
            verify(&presentation, &trusted),
            Err(VerifyError::NonSuccessfulStatus)
        ));
    }

    #[test]
    fn rejects_unknown_committed_field_even_with_valid_signature() {
        let mut fields = openings("successful", false);
        fields.insert(
            "mystery".into(),
            RevealedField {
                name: "mystery".into(),
                value: "value".into(),
                salt: hex::encode([5; SALT_LENGTH]),
            },
        );
        let signer = SigningKey::from_bytes(&[82; 32]);
        let issuer = ReceiptIssuer::new("local-demo-issuer", signer.clone());
        let issued = issuer.issue_openings(fields).unwrap();
        let presentation = issued.present(&REQUIRED_DISCLOSURE_FIELDS).unwrap();
        let trusted = HashMap::from([("local-demo-issuer".into(), signer.verifying_key())]);
        assert!(matches!(
            verify(&presentation, &trusted),
            Err(VerifyError::UnknownField)
        ));
    }

    #[test]
    fn rejects_oversized_and_malformed_input() {
        assert!(matches!(
            parse_presentation(&vec![b'x'; MAX_PRESENTATION_BYTES + 1]),
            Err(VerifyError::TooLarge)
        ));
        assert!(matches!(
            parse_presentation(b"{not json}"),
            Err(VerifyError::Malformed)
        ));
        assert!(matches!(
            parse_presentation(br#"{"unexpected":true}"#),
            Err(VerifyError::Malformed)
        ));
    }

    #[tokio::test]
    async fn rejects_replay_and_concurrent_reuse() {
        let (_, presentation, trusted) = fixture("successful", false);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("concurrent.sqlite3");
        let store = crate::storage::Store::open(path.to_str().unwrap())
            .await
            .unwrap();
        let (first, second) = tokio::join!(
            store.verify_and_record(&presentation, &trusted),
            store.verify_and_record(&presentation, &trusted),
        );
        assert_eq!([first, second].into_iter().filter(Result::is_ok).count(), 1);
        assert!(matches!(
            store.verify_and_record(&presentation, &trusted).await,
            Err(VerifyError::Replay)
        ));
    }

    #[tokio::test]
    async fn replay_guard_persists_after_reopen() {
        let (_, presentation, trusted) = fixture("successful", false);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("verifier.sqlite3");
        let path = path.to_str().unwrap();
        let store = crate::storage::Store::open(path).await.unwrap();
        store
            .verify_and_record(&presentation, &trusted)
            .await
            .unwrap();
        store.close().await;
        let reopened = crate::storage::Store::open(path).await.unwrap();
        assert!(matches!(
            reopened.verify_and_record(&presentation, &trusted).await,
            Err(VerifyError::Replay)
        ));
    }

    #[tokio::test]
    async fn hidden_values_and_salts_are_absent_from_presentation_output_and_verifier_storage() {
        let (issued, presentation, trusted) = fixture("successful", true);
        let json = serde_json::to_string(&presentation).unwrap();
        let verified = verify(&presentation, &trusted).unwrap();
        let output = format_valid_output(&verified);
        let invalid_output = format_invalid_output(&VerifyError::InvalidCommitment);
        let hidden_names = [
            "payer_name",
            "payer_phone",
            "account_balance",
            "payment_note",
        ];
        for name in hidden_names {
            let hidden = issued.openings.get(name).unwrap();
            assert!(!json.contains(&hidden.value));
            assert!(!json.contains(&hidden.salt));
            assert!(!output.contains(&hidden.value));
            assert!(!output.contains(&hidden.salt));
            assert!(!invalid_output.contains(&hidden.value));
            assert!(!invalid_output.contains(&hidden.salt));
        }

        let store = crate::storage::Store::in_memory().await.unwrap();
        store
            .verify_and_record(&presentation, &trusted)
            .await
            .unwrap();
        let recorded = store
            .verification_recorded_ids_for_test()
            .await
            .unwrap()
            .join(";");
        for name in hidden_names {
            let hidden = issued.openings.get(name).unwrap();
            assert!(!recorded.contains(&hidden.value));
            assert!(!recorded.contains(&hidden.salt));
        }
    }

    #[test]
    fn salts_are_read_from_os_randomness() {
        assert_ne!(os_salt().unwrap(), os_salt().unwrap());
    }

    #[test]
    fn trusted_key_configuration_loads_public_keys() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("trusted.json");
        let key = SigningKey::from_bytes(&[83; 32]).verifying_key();
        let config = serde_json::json!({"keys": {"configured-key": hex::encode(key.to_bytes())}});
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let trusted = load_trusted_keys(&path).unwrap();
        assert_eq!(trusted.get("configured-key"), Some(&key));
    }

    #[test]
    fn valid_output_strips_control_characters() {
        let output = format_valid_output(&VerifiedPresentation {
            revealed: vec![("recipient".into(), "merchant\nFORGED".into())],
        });
        assert_eq!(output.lines().nth(1), Some("recipient: merchantFORGED"));
    }
}
