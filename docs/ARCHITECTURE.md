# Local prototype architecture

This implementation follows the requested USSD/SMS receipt-verification product. The old Zcash wallet proposal remains in the uploaded archive and is not used by this code.

## Data path

```text
SimulatedProvider
  -> provider Ed25519 verification + event validation
  -> Store::ingest (unique provider/reference check, receipt and audit transaction)
  -> signed receipt
  -> MockSms (best-effort local notification)
  -> UssdService (session-bound latest/reference lookup)
```

`zkpay-local` runs this flow against a local SQLite file and prints a mock SMS count plus one simulated USSD response. `*XXX#` is a placeholder, not a registered shortcode. The library types are the integration seam for future gateway adapters. This build does not include HTTP routes or connect to a real provider, telecom gateway, bank, wallet, or SMS service.

## Modules

- `payment`: validated provider event data, the `PaymentProvider` trait, and a deterministic local provider whose Ed25519 signature is checked before use. Authentication evidence is over serialized event fields; changing an amount or recipient invalidates it.
- `receipt`: receipt creation, stable SHA-256 receipt identifier, and Ed25519 signing/verification. The verifier requires an explicit key-id-to-public-key trust map.
- `storage`: SQLite schema, transactional insert and duplicate reference constraint, payer-scoped retrieval, and minimal audit events. SQLite file mode is available with `Store::open`; tests normally use an in-memory database.
- `ussd`: an in-process state machine bound to a caller-supplied user identity and session identifier. It expires sessions after three minutes, caps active sessions and input length/count, and applies payer-scoped receipt lookup.
- `sms`: message formatting and a local mock adapter. The mock is only invoked after event verification and record commit. Delivery failure does not remove the valid receipt.
- `main`: local runnable demonstration only.

## Persistence and consistency

The provider/reference pair is a SQLite primary key, so duplicate or concurrent replay attempts cannot create a second receipt or SMS. Payment row and `payment.accepted` audit row commit together. SMS happens after commit because an external delivery cannot share a SQLite transaction. The `sms_sent` column records a successful adapter call, but this prototype has no retry worker or crash-safe delivery guarantee.

Receipt retrieval SQL requires both receipt ID and payer ID. A miss returns the same `NotFound` result for unknown and other users' references to reduce reference enumeration.

## Cryptographic details

Events and receipts use Ed25519 signatures. Receipt identifiers are the first sixteen SHA-256 bytes of the JSON receipt with an empty ID, hex encoded and prefixed with `ZKP-`. The ID is an identifier, not proof. Proof of the payment claim is the authenticated provider event; proof that the receipt bytes were not changed is the receipt signature. Serialization is a Rust struct's Serde JSON representation, so any multi-language deployment must publish and test an explicit canonical encoding before interoperation.

The demo signing seeds are fixed in source and are unsafe for real use. A real deployment needs managed provider and receipt keys, key rotation, a public key distribution/trust process, persistent secure configuration, and revocation policy.

## Later selective disclosure

The signed receipt currently exposes all of its fields to anyone who receives it. Zero-knowledge selective disclosure could later prove predicates such as “currency is KES” or “amount is at least X” while hiding other fields. That would need a reviewed proof system, circuit/schema versioning, issuer-key binding, revocation design, and an explicit privacy analysis. There are no zero-knowledge proofs in this prototype.
