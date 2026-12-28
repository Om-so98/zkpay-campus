# ZKPay

**Verify payment evidence. Share cryptographically verifiable receipts with less disclosure.**

ZKPay is a privacy-conscious payment verification and receipt project for ordinary individuals and consumers. It aims to help people independently check authenticated payment evidence and share receipts without exposing unrelated payment information.

> **Status: local prototype.** The repository contains a Rust simulation of payment verification, signed receipts, a USSD session state machine, mock SMS notifications, and a selective-disclosure verifier. It is not a production payment-verification service. No real payment rails, telecom gateways, SMS delivery, Zcash, blockchain, or zero-knowledge proofs are connected.

## Why ZKPay

Payment confirmations can be hard to verify independently. SMS messages and screenshots can be forged, while ordinary receipts may reveal more personal or payment information than a recipient needs. People need a way to check that a payment claim came from a trusted source and to share only the facts needed for a particular purpose.

ZKPay's trust model starts with authenticated payment-provider evidence. A user-submitted SMS or screenshot is not accepted as proof that a payment happened. SMS can notify a user, but receipt verification must work independently of SMS delivery.

## Product goals and boundaries

ZKPay aims to:

- Validate authenticated payment events and reject replays.
- Issue signed receipts that can be checked independently.
- Provide an interactive USSD experience and SMS notifications through approved integrations when available.
- Minimize disclosure of unrelated payment information.

ZKPay does **not** hold, transfer, or custody money and does not initiate payments. It is not a bank, wallet, exchange, payment processor, or money-moving payment gateway. Any payment claim must come from authenticated evidence provided by a supported payment provider.

## How the receipt trust model works

1. A payment provider supplies an authenticated event.
2. ZKPay validates required fields, amount, currency, timestamp, and successful status, and rejects duplicate provider references.
3. ZKPay creates a receipt and signs it with Ed25519. SHA-256 identifies receipt data and commits to fields; a hash alone does not prove a payment.
4. A verifier checks the trusted issuer key and receipt signature. The current selective presentation also checks disclosed field values against salted commitments.
5. A later zero-knowledge proof system could let a user prove selected facts while hiding unrelated values. The current salted commitments are **not** zero-knowledge proofs.

## USSD and SMS experience

### USSD: interactive interface

USSD is intended to work through a phone's dialer, using numbered menus to check a latest payment, retrieve a receipt, and verify a reference. The code currently has an in-process session state machine with those menu labels, invalid-input handling, session expiry, and payer-bound receipt lookup. The `Verify reference` menu currently follows the same lookup path as receipt retrieval; it does not independently verify the receipt signature inside the USSD handler. It uses the placeholder `*XXX#`; no shortcode has been registered.

Back navigation and a full cancel flow are not implemented. The current code is a service-level simulation, not a phone-like dial screen or a telecom integration.

### SMS: notification interface

SMS is a notification channel, not authoritative payment evidence and not an end-to-end encrypted channel. The mock adapter formats a successful-payment notification with a receipt reference, time, amount, currency, recipient, and status. It stores messages in memory and sends no real SMS. The current template does not yet include retrieval instructions.

## Local USSD/SMS simulator

The local tools are a development and learning environment, not a real telecom integration. Today the CLI can run a one-shot payment-to-receipt scenario and print a simulated USSD response. The `UssdService` and `MockSms` can be exercised from Rust code and tests, but there is no simplified mobile-phone UI, SMS inbox, or interactive multi-user simulator yet.

The planned simulator will provide a simulated dial screen, numbered USSD menus, back/cancel/timeout behavior, an SMS inbox, multiple fictional users and payments, and scenarios for successful, pending, failed, invalid-reference, and malicious-input cases. None of these scenarios will make real payments, send real SMS, or require a registered shortcode.

## Verified implementation status

### Implemented

- Rust payment models and a `PaymentProvider` trait with a local simulated provider that authenticates events using Ed25519.
- Event validation, successful-payment checks, and SQLite uniqueness protection for provider transaction references.
- Full receipt generation, SHA-256 receipt identifiers, Ed25519 signatures, and receipt signature verification.
- Selective receipt presentations: each committed field gets a 16-byte salt from the Unix OS random source; presentations carry all commitments and reveal only chosen field values and salts.
- A strict verifier CLI that reads trusted public keys from local `zkpay-trusted-keys.json` configuration, requires amount, currency, recipient, timestamp, status, and transaction ID, and records accepted transaction IDs in SQLite to reject reuse.
- A local `demo` command that writes a selective presentation and its matching public key file, refuses to overwrite existing files, and does not write the generated issuer private key.
- A SQLite-backed store, an in-process USSD state machine, and an in-memory mock SMS adapter.
- Rust unit tests for provider and receipt tampering, signature and field validation, replay, session isolation, persistence, SMS sanitization, and selective disclosure.

The selective salt and issuer-key generation use `/dev/urandom` on Unix. Salt/key generation reports an error on non-Unix platforms. The basic no-argument CLI simulation uses fixed demo signing seeds; those are not production credentials.

### In progress / partially implemented

- USSD menus, timeout, input limits, latest-payment lookup, and receipt-reference lookup exist in-process. Back/cancel behavior, a phone-like interface, and telecom callback authentication do not.
- The payment model includes pending and failed statuses, but current event validation and receipt issuance accept successful payments only. Pending/failed scenarios are part of the planned simulator, not the current CLI flow.
- The SMS renderer and mock adapter exist. There is no inbox UI, delivery retry, or real SMS adapter.
- SQLite persists payments and accepted verifier transaction IDs. USSD sessions and mock SMS messages remain in memory.
- Security tests and threat-model notes exist, but they are not an independent security audit or a production assurance claim.

### Planned

- A local multi-user USSD/SMS phone simulator with fictional success, failure, pending, invalid-reference, and malicious-input scenarios.
- More complete navigation and cancellation behavior in the USSD session flow.
- Research and review of actual zero-knowledge selective-disclosure proofs. The current salted-hash approach reveals selected values directly to a verifier.
- Authenticated provider webhooks and approved payment, USSD, and SMS gateway adapters, only after the necessary partner and operational approvals.
- Production-grade signing-key custody and rotation, receipt revocation, durable notification retries, stronger operational rate limiting, and a formal security review.

## Architecture

The current project is a Rust library and local CLI. Tokio provides async runtime support for SQLx/SQLite and the session API. Serde handles serialization. Ed25519 signs provider events and receipts; SHA-256 produces receipt IDs and field commitments.

```text
Simulated payment provider
        |
        v
Authentication and event validation
        |
        v
Signed receipt / selective field commitments
        |
        +------> SQLite receipt storage and replay guard
        +------> In-process USSD session API
        +------> In-memory mock SMS adapter
```

There are no Axum routes or network endpoints in this checkout. Axum or another minimal HTTP layer may be evaluated when gateway callbacks are actually needed; it is not part of the current implementation. The local simulator and a future production backend are separate concerns: the simulator creates fictional events locally, while production adapters would need authenticated provider and telecom integrations.

## Security and privacy

- **Evidence authentication:** the receipt issuer accepts payment-derived receipts only after provider-event verification. The provider in this prototype is local and simulated.
- **Receipt integrity:** Ed25519 signatures detect changes to signed receipts and commitment lists. Verifiers use trusted public keys from local configuration, not keys supplied by a presentation.
- **Replay protection:** SQLite rejects duplicate provider references and reused transaction IDs in the local verifier database.
- **Session isolation:** USSD sessions are bound to the user identifier supplied by the caller. A future gateway must authenticate the subscriber before passing that identifier.
- **Input and abuse controls:** the verifier bounds input size and field sizes; the USSD state machine bounds session count, input length, and session requests. Global subscriber/IP rate limiting is not implemented.
- **Disclosure limits:** a selective presentation still reveals field names and all commitment hashes. Required amount, currency, recipient, time, status, and transaction ID are disclosed to its verifier. This is not anonymity or zero knowledge.
- **Key and data handling:** demo keys are not production keys. SQLite data is not encrypted at rest, and key rotation/revocation is not implemented. The verifier's replay table stores transaction IDs only; the project does not log full SMS bodies.
- **SMS exposure:** SMS is not end-to-end encrypted. A person with access to a phone may see its messages. ZKPay cannot guarantee privacy in every circumstance or prevent coercion.

User-submitted SMS messages and screenshots are not trusted evidence. Real deployment requires authenticated payment-provider integrations and approved telecom/SMS integrations, secure credential handling, operational abuse controls, and independent review.

## Run the prototype

Prerequisites: Rust and Cargo. `Cargo.toml` declares Rust 1.94 or newer.

Run the basic local payment, receipt, mock SMS, and USSD demonstration:

```bash
cargo run
```

Issue and verify a selective presentation:

```bash
cargo run -- demo
cargo run -- verify zkpay-demo-presentation.json
cargo run -- verify zkpay-demo-presentation.json
```

The first verification prints `VALID` and the required revealed fields. The second prints `INVALID: transaction ID already used` and exits nonzero. `demo` creates `zkpay-demo-presentation.json` and `zkpay-trusted-keys.json` in the current directory and refuses to overwrite either. The local SQLite database is `zkpay-local.sqlite3`. These generated files are covered by `.gitignore`.

Run the repository checks:

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Repository layout

```text
src/main.rs       Local CLI demonstrations and verifier command
src/payment.rs    Payment event models and simulated provider
src/receipt.rs    Signed full receipts and verification
src/selective.rs  Salted commitments, presentations, and verifier
src/storage.rs    SQLite storage and replay protection
src/ussd.rs       In-process USSD session state machine
src/sms.rs        SMS template and mock adapter
docs/             Architecture, threat model, security and selective-disclosure notes
```

## Roadmap

| Stage | Scope | Status |
|---|---|---|
| 1 | Rust foundation and payment models | Implemented |
| 2 | Simulated provider authentication | Implemented |
| 3 | Signed receipt generation and verification | Implemented |
| 4 | USSD session and menu simulation | Partially implemented; no phone UI, back, or cancel flow |
| 5 | SMS notification simulation | Partially implemented; mock adapter only, no inbox or delivery service |
| 6 | SQLite persistence and end-to-end integration | Partially implemented; core records and verifier replay IDs persist, sessions and mock SMS do not |
| 7 | Security tests, documentation, and audit | Partially implemented; tests/docs exist, independent audit does not |
| 8 | Research zero-knowledge selective disclosure | Planned; current salted commitments are not zero-knowledge proofs |
| 9 | Evaluate approved telecom and payment integrations | Planned |

## Contributing

Contributions should keep payment evidence authenticated, preserve the local-only boundary unless an integration is explicitly designed, and include focused tests for security-sensitive changes. Do not submit real credentials, personal payment data, or live provider/SMS integrations. There is no `CONTRIBUTING.md` yet; open an issue or pull request with a clear description of the change and its validation.

## Project history and license

The repository includes an older ZKPay Campus/Zcash wallet proposal in an uploaded archive. It is historical material and does not describe this project's current product direction or implementation.

`Cargo.toml` declares MIT metadata, but this checkout has no top-level `LICENSE` file. Confirm the intended license before distributing the project.

## Earlier proposal

The [Zcash wallet proposal](docs/ZCASH_WALLET_PROPOSAL.md) is kept for reference. This prototype has no Zcash integration.
