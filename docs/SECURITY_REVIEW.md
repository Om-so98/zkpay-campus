# Security review — local prototype

Review scope: initial local implementation, including provider validation, receipt signing, SQLite persistence, USSD sessions, and mock SMS. Findings below are limited to the code and tests in this repository; passing tests do not establish production security.

## Findings and fixes

| Severity | Finding | Fix / disposition |
|---|---|---|
| High (prototype boundary) | Demo provider and receipt signing keys are fixed in source. | Kept only for deterministic local simulation and documented as unusable for real funds or deployment. No production key loader is present. |
| High (deployment boundary) | No HTTP/gateway authentication exists, and USSD user identity is supplied by caller. | The build exposes a library state machine and CLI simulation only. Future gateway adapter must authenticate and bind identity before invoking it. |
| Medium | Duplicate transactions could otherwise issue multiple receipts/SMS under retries. | SQLite primary key on provider/reference; concurrent and repeated-event tests assert one record and one mock SMS. |
| Medium | Receipt lookup by untrusted reference could disclose other users' data. | Query scopes on both receipt ID and payer ID and returns `NotFound` on cross-user access; covered by test. |
| Medium | Arbitrary recipient names could inject lines, misleading display characters, or secret-like labels into SMS. | Rendered recipient name is restricted to letters, digits, whitespace and a small punctuation set, then bounded; labels containing PIN/OTP/password-like tokens become generic `Recipient`. Malicious text test covers newline, markup and PIN-shaped text. |
| Medium | SMS adapter failure could roll back or conceal a valid payment. | Payment and audit commit before best-effort SMS; failure test confirms the receipt remains retrievable. Retry is not implemented. |
| Medium | Database query failure and interrupted persistence paths could be mishandled. | SQL errors propagate through `ZkPayError`; closed-pool test checks failure and file-reopen test checks committed data. More crash/recovery testing remains. |
| Low | Invalid amounts, currency, provider fields, and unsuccessful statuses could enter receipt generation. | Validation rejects missing/oversized fields, zero/excessive amount, unsupported currency, future/negative timestamp, and non-success status before signing. |

## Tests mapped to abuse cases

- Forged/tampered amount or recipient: provider signature verification test and forged-event ingestion test.
- Repeated/replayed provider reference: duplicate ingestion and concurrent duplicate ingestion tests.
- Altered receipt fields and unknown signing key: receipt verification test.
- Cross-user receipt retrieval and USSD session access: payer-scoped retrieval and session-binding tests.
- Expiry and malformed USSD input: state-machine tests.
- SMS injection/length and duplicate SMS: sanitization test and provider replay tests.
- Storage outage and persistence: closed-pool and SQLite reopen tests.

## Remaining risks

No real provider/telecom gateway authentication, production keys, encryption at rest, receipt revocation, notification retry, durable distributed sessions, global rate limiting, privacy retention policy, or independent audit exists. The event signature is a local simulation credential and cannot establish any real payment. The local CLI and Rust API are not a deployable gateway service.

## Selective disclosure verifier additions

- Each included field gets an independent 16-byte salt from `/dev/urandom` on Unix. Non-Unix builds fail closed for salt generation. No dependency was added.
- The verifier uses Ed25519 `verify_strict`, a signed domain/version/key ID and ordered commitments, caller-supplied trusted-key configuration, strict field validation, a 32 KiB input cap, and a unique SQLite transaction-ID table.
- Tests exercise altered values, wrong salts, forged signatures, unknown keys and names, missing/duplicate fields, unsuccessful status, malformed/oversized input, concurrent replay, restart replay, and hidden sentinel absence from serialized presentations, rendered output, and verifier storage.
- The verifier has no logging framework. Its replay table stores only transaction IDs. Field names and hashes remain visible in a presentation, and the design is not zero knowledge. SQLite loss resets local replay protection; key trust and rotation remain operational responsibilities.
