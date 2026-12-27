# Threat model

## Assets

- Correctness of the payment claim and receipt signature.
- Payer and recipient identifiers and payment facts in SQLite.
- Receipt signing and provider authentication keys.
- Session isolation and the fact that no duplicate notification is generated for a duplicate provider event.

## Trust boundaries

1. The simulated provider is trusted only because its local key authenticates test events. Its public `authenticate` function is a demo convenience, not an authorization boundary.
2. `Store::ingest` trusts only a `PaymentProvider` implementation that verifies the attached evidence and validates event fields.
3. A USSD gateway must authenticate the subscriber and bind its trusted identity to the `user` argument. This prototype accepts that identity from its caller and has no gateway or HTTP authentication layer.
4. SMS is exposed, unencrypted transport. Message content is deliberately limited; possession of a phone can expose it.
5. The local filesystem and process are trusted. Database encryption, OS account isolation, backups, and production key storage are outside this prototype.

## Abuse cases and current controls

| Threat | Control | Limit |
|---|---|---|
| Forged or altered provider event | Ed25519 evidence verified before storage; validation rejects malformed, non-success, unsupported-currency and invalid-amount events | Demo private key is embedded and provider verifier is local only |
| Replay or duplicate provider reference | Unique `(provider, provider_reference)` primary key; concurrent insert test | A real provider's event ID semantics and retention window must be agreed |
| Receipt tampering or unknown signing key | Ed25519 receipt signature over all fields and key-id trust map | No production key registry or revocation feed |
| Unauthorized receipt lookup | SQL scopes lookup by receipt ID and payer ID; non-owner receives `NotFound` | The caller identity must be authenticated by the future gateway |
| Cross-user USSD session use | Each session is bound to its opening user and checked on every input | Session memory is local to one process and depends on a trusted gateway-provided user value |
| Expired, malformed, repeated USSD calls | 180-second expiry, 64-character input cap, 12-input session cap, 4096 active-session cap | No distributed/global IP or subscriber rate limiter |
| SMS text injection | Recipient text whitelist, length cap, fixed template, no user-supplied SMS body | Real gateway encoding/segment rules need provider-specific validation |
| Duplicate SMS from replay | Duplicate event is rejected before SMS adapter call; database uniqueness is authoritative | Crash after gateway delivery and before marking sent needs gateway idempotency or reconciliation |
| SMS/provider outage | Receipt commit is independent from SMS delivery result | No notification retry workflow yet |
| Database interruption | SQL errors propagate; payment and acceptance audit insert share one transaction | Filesystem failure modes and operational recovery are not exhaustively tested |

## Privacy notes

SQLite stores complete receipt JSON, including sender and recipient identifiers, in plaintext. The mock only stores messages in memory and application output does not print message bodies. Audit rows contain a receipt ID and event name, not names or phone numbers. `sender_id` and `recipient_id` are opaque demo identifiers; no phone number format or phone-number encryption is implemented.

SMS is not end-to-end encrypted. ZKPay cannot protect a receipt from someone with physical access to a phone. The system does not hold, transfer, or initiate funds.

## Deployment prerequisites

Before any real pilot: replace demo keys; establish key rotation/revocation and public-key distribution; add authenticated provider webhooks with timestamp/nonce policy; authenticate USSD gateway callbacks and bind sessions to verified subscriber identity; use protected storage and backups; add abuse monitoring and per-subscriber rate limits; design notification retry/idempotency; review privacy/retention; and perform an independent security review. No production security claim is made.
