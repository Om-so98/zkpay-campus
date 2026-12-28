# ZKPay

**Verify payment evidence. Share cryptographically verifiable receipts with less disclosure.**

ZKPay is a privacy-conscious payment verification and receipt project for ordinary people. It aims to help users check authenticated payment evidence and share the facts a recipient needs without exposing unrelated payment information.

> **Development status: local prototype.** This repository contains Rust code using simulated payment-provider evidence, signed receipts, an in-process USSD session state machine, a mock SMS adapter, and a selective-disclosure verifier. It is not a production payment-verification service. There are no real payment rails, telecom gateways, SMS delivery, Zcash integration, blockchain use, or zero-knowledge proofs.

## The problem

Payment confirmations can be difficult to check independently. SMS messages and screenshots can be forged, while sharing an ordinary receipt may disclose more personal or payment information than necessary. Users need ways to establish that a payment claim came from a trusted source and to share only the details needed for a particular purpose.

ZKPay treats authenticated provider evidence as the source of a payment claim. A user-submitted SMS or screenshot is never authoritative evidence. SMS can notify a user, but cryptographic receipt verification must be independent of SMS delivery.

## Product boundaries

ZKPay does not hold, transfer, or custody money and does not initiate payments. It is not a bank, wallet, exchange, payment processor, or money-moving payment gateway. A payment claim must originate from authenticated evidence supplied by a supported payment provider.

## How ZKPay works

1. A payment provider supplies an authenticated event.
2. ZKPay validates required fields, amount, currency, timestamp, and successful status, and rejects duplicate provider transaction references.
3. ZKPay creates and signs a receipt with Ed25519. SHA-256 identifies receipt data and commits to selective fields; a hash by itself is not proof that a payment happened.
4. A verifier checks the receipt or commitment-list signature using a trusted issuer public key. The selective verifier also checks disclosed values and salts against their commitments.
5. Future zero-knowledge proofs may allow users to prove selected payment facts while hiding unrelated values. The current salted-hash and signature design is **not** a zero-knowledge proof.

## USSD and SMS

### USSD: interactive menus

USSD is intended to work through a phone's dialer with numbered menus. The in-process `UssdService` currently offers:

1. Check latest payment.
2. Retrieve a receipt by reference.
3. Verify a reference.
4. Exit.

The service handles invalid input, expires sessions, bounds session/input counts, and scopes receipt lookup to the session's user identifier. The menu's “Verify a reference” option currently uses the same lookup path as retrieval; it does not independently verify the receipt signature within the USSD handler. There is no back navigation, distinct cancel flow, registered shortcode, or telecom callback integration. `*XXX#` is only a placeholder.

### SMS: notifications only

The SMS mock formats a successful-payment notification with a receipt reference, time, amount, currency, recipient, and status. It stores messages in memory; it does not send SMS. The current template does not include instructions for retrieving or verifying the receipt.

SMS is not end-to-end encrypted and is not authoritative payment evidence. A person with access to a phone may see its messages. ZKPay cannot guarantee privacy in every circumstance or prevent coercion.

## Local USSD/SMS simulator

The current local tools are a development simulator, not a phone-like mobile simulator or real telecom integration. The no-argument CLI runs a one-shot fictional payment-to-receipt scenario and prints a simulated USSD response. `UssdService` and `MockSms` can also be called from Rust code and tests.

A fuller local simulator is planned with a simulated dial screen, interactive menus, back/cancel/timeout behavior, an SMS inbox, multiple fictional users and payment records, and successful, failed, pending, invalid-reference, and malicious-input scenarios. The current payment event validator accepts successful events only; failed and pending cases are not currently browsable scenarios. The simulator will not make real payments, send real SMS, or require a shortcode.

## Development status

### Implemented

- Rust payment-event models and a `PaymentProvider` trait with a local simulated provider that authenticates event fields using Ed25519.
- Payment validation and SQLite uniqueness protection for provider transaction references.
- Full receipt creation, SHA-256 receipt IDs, Ed25519 signatures, and receipt-signature verification.
- Selective presentations with one 16-byte salt per committed field, generated from `/dev/urandom` on Unix. A presentation carries all commitments but only chosen field names, values, and salts.
- A verifier CLI that reads trusted public keys from local `zkpay-trusted-keys.json` configuration, requires amount, currency, recipient, timestamp, status, and transaction ID, and stores accepted transaction IDs in SQLite to reject reuse.
- A `demo` command that issues a simulated payment receipt, writes a presentation revealing only the required fields, and writes its matching public key. It refuses to overwrite either file and does not write the generated issuer private key.
- A SQLite-backed store, an in-process USSD state machine, an in-memory mock SMS adapter, and Rust tests for authentication, tampering, replay, privacy, sessions, persistence, and SMS handling.

Selective salt and demo issuer-key generation use the Unix OS random source. They fail closed on non-Unix platforms. The no-argument simulation uses fixed demo signing seeds; these are not production credentials.

### In progress / partially implemented

- USSD latest-payment and receipt-reference lookup, timeout, and input/session limits are implemented in-process. There is no phone UI, separate back/cancel flow, or authenticated telecom callback layer.
- The SMS template and mock adapter exist, but there is no inbox UI, delivery retry, or real SMS adapter.
- Payments and accepted verifier transaction IDs persist in SQLite; USSD sessions and mock SMS messages remain in memory.
- Security tests and threat-model documentation exist. They are not an independent security audit or production assurance.

### Planned

- A local multi-user USSD/SMS phone simulator with fictional success, failure, pending, invalid-reference, and malicious-input cases.
- More complete USSD navigation and cancellation.
- Research and review of actual zero-knowledge selective-disclosure proofs.
- Authenticated provider webhooks and approved payment, USSD, and SMS gateway adapters.
- Production key custody and rotation, receipt revocation, durable SMS retries, broader abuse controls, and independent security review.

## Architecture

The current project is a Rust library and local CLI. Tokio supports asynchronous storage and session APIs; SQLx provides SQLite access; Serde handles serialization; Ed25519 signs provider events and receipts; SHA-256 creates receipt identifiers and field commitments.

```text
Simulated payment provider
        |
        v
Authentication and event validation
        |
        v
Signed receipt and selective field commitments
        |
        +------> SQLite records and replay guard
        +------> In-process USSD session API
        +------> In-memory SMS mock
```

There are no Axum routes or network endpoints in this repository. A minimal HTTP layer may be considered if gateway callbacks are designed later. The local simulator and any future production backend are separate: the simulator creates fictional events locally, while production use would require authenticated provider evidence and approved telecom integrations.

## Security and privacy

- Payment-derived receipt issuance requires verified provider evidence. The provider here is simulated and uses demo credentials.
- Receipt and commitment-list signatures detect changes. Verifier trust keys come from local configuration, not from the presentation.
- SQLite rejects duplicate provider references and reused verifier transaction IDs.
- USSD sessions bind to a caller-supplied user ID; a future gateway must authenticate subscribers before supplying it.
- Input sizes and session counts are bounded. There is no global subscriber or IP rate limiter.
- Selective presentations expose field names and all commitment hashes. Amount, currency, recipient, timestamp, status, and transaction ID must be revealed to the verifier. This is not anonymity or zero knowledge.
- SQLite data is not encrypted at rest. Key rotation and receipt revocation are not implemented. The verifier replay table stores transaction IDs only; the project does not log full SMS bodies.
- User-submitted SMS and screenshots are not trusted evidence. SMS is not encrypted end to end.

Real deployment would require authenticated provider integrations, approved telecom/SMS integrations, secure credential handling, operational abuse controls, and independent review. This prototype makes no claim of absolute security or privacy.

## Setup, demo, and tests

Prerequisites: Rust and Cargo. `Cargo.toml` declares Rust 1.94 or newer.

Build/check the project:

```bash
cargo check
```

Run the basic payment, receipt, mock SMS, and USSD console scenario:

```bash
cargo run
```

Issue and verify a selective presentation:

```bash
cargo run -- demo
cargo run -- verify zkpay-demo-presentation.json
cargo run -- verify zkpay-demo-presentation.json
```

The first verification prints `VALID` and the revealed required fields. The second prints `INVALID: transaction ID already used` and exits nonzero. The demo creates `zkpay-demo-presentation.json` and `zkpay-trusted-keys.json` in the current directory and refuses to overwrite either. Verification creates or uses `zkpay-local.sqlite3`. These generated files are ignored by Git. Move or remove the demo files before issuing another presentation.

Run formatting, lint, and tests:

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Repository layout

```text
src/main.rs       Local demos and verifier CLI
src/payment.rs    Payment-event models and simulated provider
src/receipt.rs    Signed full receipts and verification
src/selective.rs  Salted commitments, presentations, and verifier
src/storage.rs    SQLite persistence and replay protection
src/ussd.rs       In-process USSD session state machine
src/sms.rs        SMS template and mock adapter
docs/             Architecture, security, threat-model, and selective-disclosure notes
```

## Roadmap

| Stage | Scope | Status |
|---|---|---|
| 1 | Rust foundation and payment models | Implemented |
| 2 | Simulated provider authentication | Implemented |
| 3 | Signed receipt generation and verification | Implemented |
| 4 | USSD session and menu simulation | Partially implemented; no phone UI, back, or cancel flow |
| 5 | SMS notification simulation | Partially implemented; mock adapter only, no inbox or delivery service |
| 6 | SQLite persistence and end-to-end integration | Partially implemented; core records and replay IDs persist, sessions and mock SMS do not |
| 7 | Security tests, documentation, and audit | Partially implemented; tests and docs exist, independent audit does not |
| 8 | Research zero-knowledge selective disclosure | Planned; current salted commitments are not zero-knowledge proofs |
| 9 | Evaluate approved telecom and payment integrations | Planned |

## Historical proposal

The [ZKPay Campus Zcash wallet proposal](docs/ZCASH_WALLET_PROPOSAL.md) is historical and non-authoritative for this product direction. This prototype has no Zcash integration.
