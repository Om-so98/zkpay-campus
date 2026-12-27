use crate::receipt::Receipt;

pub const MAX_SMS_CHARS: usize = 160;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsMessage {
    pub recipient: String,
    pub body: String,
}

pub trait SmsAdapter: Send + Sync {
    fn send(&self, message: SmsMessage) -> Result<(), String>;
}

#[derive(Default)]
pub struct MockSms {
    messages: std::sync::Mutex<Vec<SmsMessage>>,
}

impl MockSms {
    pub fn messages(&self) -> Vec<SmsMessage> {
        self.messages
            .lock()
            .expect("mock SMS mutex poisoned")
            .clone()
    }
}

impl SmsAdapter for MockSms {
    fn send(&self, message: SmsMessage) -> Result<(), String> {
        if message.body.chars().count() > MAX_SMS_CHARS {
            return Err("SMS exceeds character limit".into());
        }
        self.messages
            .lock()
            .map_err(|_| "mock SMS unavailable".to_string())?
            .push(message);
        Ok(())
    }
}

pub fn render(receipt: &Receipt) -> SmsMessage {
    let recipient_name = sanitize_recipient_name(&receipt.recipient_name, 32);
    let body = format!(
        "ZKPay: Payment confirmed. Ref: {} Amount: {} {}.{:02} To: {} Time: {} EAT Status: Successful.",
        receipt.receipt_id,
        receipt.currency,
        receipt.amount_minor / 100,
        receipt.amount_minor % 100,
        recipient_name,
        receipt
            .paid_at
            .with_timezone(&chrono::FixedOffset::east_opt(3 * 3600).expect("valid offset"))
            .format("%d %b %Y %H:%M")
    );
    SmsMessage {
        recipient: receipt.payer_id.clone(),
        body: truncate_chars(&body, MAX_SMS_CHARS),
    }
}

pub fn sanitize_recipient_name(text: &str, max: usize) -> String {
    let secret_label = ["pin", "otp", "password", "passcode", "secret"];
    if text
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| secret_label.contains(&word.to_ascii_lowercase().as_str()))
    {
        return "Recipient".into();
    }
    let cleaned: String = text
        .chars()
        .filter(|c| c.is_alphanumeric() || c.is_whitespace() || matches!(c, '.' | ',' | '-' | '\''))
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    truncate_chars(cleaned.trim(), max)
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn malicious_recipient_is_sanitized_and_sms_is_bounded() {
        let receipt = Receipt {
            receipt_id: "ZKP-12345678".into(),
            provider_reference: "x".into(),
            payer_id: "payer".into(),
            recipient_id: "r".into(),
            recipient_name: "Shop\nPIN: 1234 <script>".into(),
            amount_minor: 50000,
            currency: "KES".into(),
            paid_at: Utc::now(),
            status: "successful".into(),
            signing_key_id: "key".into(),
        };
        let sms = render(&receipt);
        assert!(!sms.body.contains('\n'));
        assert!(!sms.body.contains('<'));
        assert!(sms.body.chars().count() <= MAX_SMS_CHARS);
        assert!(!sms.body.contains("PIN"));
    }
}
