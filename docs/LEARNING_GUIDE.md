# Rust learning guide

## Project entry point

`main.rs` runs a local payment, writes a signed receipt to SQLite, invokes the mock SMS adapter, and exercises the USSD service once. `lib.rs` exports modules so tests and a future gateway can call the same logic without shelling out. `Result<T, ZkPayError>` makes expected failures visible to callers.

## Payment module

**Problem:** application code must distinguish authenticated provider evidence from user claims. `PaymentEvent` is the typed data model, `PaymentProvider` is a trait (a contract future provider adapters can implement), and `SimulatedProvider` signs event bytes with Ed25519. `verify` checks the signature before a receipt can be issued. Validation also checks required fields, supported currency, amount, timestamp, and successful status.

Rust concepts: structs hold related values; enums restrict status to named cases; traits allow implementations to be swapped; references such as `&dyn PaymentProvider` borrow an adapter without taking ownership; `Result` carries either a value or a failure.

Data moves from `PaymentEvent`, to `AuthenticatedPaymentEvent`, then into `Store::ingest`. The code assumes the provider's verification key is trusted. Here the key is a demo key in source, so this assumption is only suitable for a local exercise.

## Receipt module

**Problem:** a recipient needs a stable receipt identifier and a way to detect edits. A receipt copies only validated facts. SHA-256 creates an identifier; Ed25519 signs the serialized receipt. `verify` needs a trusted key map and rejects unknown key IDs as well as bad signatures.

Rust concepts: Serde derives serialization for structs; `HashMap` represents a key registry; `?` forwards errors; `&Receipt` borrows data without copying it. Hashes identify data but do not prove a payment. The provider signature authenticates the original event, while the receipt signature protects the issued receipt.

## Storage module

**Problem:** repeated provider callbacks must not create duplicate receipts. SQLx sends bound values to SQLite, while the database primary key enforces uniqueness even under concurrent calls. A transaction groups the payment row and audit row. The SMS call happens after commit because it cannot participate in the local database transaction.

Rust concepts: `async`/`await` lets database work yield while waiting; `SqlitePool` reuses connections; `Store` owns a pool and is cheaply cloned as a shared handle. Database and serialization failures are converted into `ZkPayError`.

Receipt retrieval filters on both receipt reference and payer identifier. SQLite file mode persists data; in-memory mode keeps tests isolated. Data is plaintext and the audit table is not tamper-evident.

## USSD module

**Problem:** one menu request is spread across several calls, so the service needs state without mixing users. `Session` stores a bound user, current state, last activity time, and request count. A Tokio mutex protects the session map while async handlers access it. Input size, session lifetime, total sessions, and number of inputs are bounded.

Rust concepts: `enum State` prevents arbitrary state strings; `Arc<Mutex<_>>` shares mutable memory safely across async tasks; cloning `State` lets the code release the lock before awaiting a database query. The gateway must authenticate the caller because this module trusts its `user` argument.

## SMS module

**Problem:** a validated receipt should create a short notification without treating SMS as proof. `SmsAdapter` abstracts delivery and `MockSms` records messages in memory. The renderer uses a fixed template, strips risky recipient characters, and limits the body length.

Rust concepts: a trait defines the adapter boundary; `Mutex<Vec<SmsMessage>>` safely collects test messages; owned `String` values move into the adapter. SMS is exposed text. A real adapter needs provider-specific character encoding and idempotency behavior.

## Useful experiments

1. Change a signed event amount in `payment_tests` and observe provider verification fail.
2. Change a signed receipt recipient in `receipt_tests` and observe signature verification fail.
3. Use a second payer in a USSD test and inspect the `NotFound` result.
4. Make `BrokenSms` return an error and confirm the receipt remains in SQLite.
5. Replace the demo signing key only in a local experiment and observe old receipts require the old trusted public key.

Current tests are executable examples, not a proof that the system is production safe. The implementation has no zero-knowledge proof. Selective disclosure is described in `ARCHITECTURE.md` as future work only.
