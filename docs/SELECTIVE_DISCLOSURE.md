# Selective disclosure verifier

## Scope

This is a local, simulated-data feature. It uses salted SHA-256 field commitments and Ed25519 signatures. It has no Zcash integration and no zero-knowledge proofs. A disclosed field is visible to the verifier; this is selective disclosure through salted commitments, not a proof that hides information from the verifier.

## Issuance and commitment format

`ReceiptIssuer::issue_authenticated_payment` verifies an authenticated provider event before building the six required payment fields. `issue_authenticated_payment_with_optional_fields` can add the four optional hideable fields. For each supplied field it reads an independent 16-byte salt from the Unix OS CSPRNG at `/dev/urandom`. No RNG crate was added. On non-Unix platforms this implementation reports that secure salt generation is unavailable.

The supported names are `amount`, `currency`, `recipient`, `timestamp`, `status`, `transaction_id`, `payer_name`, `payer_phone`, `account_balance`, and `payment_note`. The first six are required in every presentation. The last four may be omitted from a presentation. `recipient` is an opaque recipient identifier; amount is an integer in minor currency units; timestamp is RFC 3339; and status must be `successful` for a valid verification.

For each field the commitment is:

```text
SHA-256(u32be(length(salt)) || salt ||
        u32be(length(name)) || UTF8(name) ||
        u32be(length(value)) || UTF8(value))
```

The issuer sorts the field list by field name and signs a binary envelope with Ed25519. The signed bytes contain length-prefixed domain tag `ZKPay:SelectiveReceipt:v1`, version `1`, key ID, commitment count, then each ordered field name and 32-byte commitment. The domain and version in the JSON envelope must exactly match those signed constants.

The presentation carries that envelope (including every commitment and the signature), plus only the name, value, and salt of fields chosen for disclosure. The verifier can recompute disclosed commitments. Hidden values and their salts are not serialized into the presentation.

## Verification

Run the three-step demo:

```text
cargo run -- demo
cargo run -- verify zkpay-demo-presentation.json
cargo run -- verify zkpay-demo-presentation.json
```

`demo` simulates an authenticated payment, generates a fresh in-memory issuer key, and creates `zkpay-demo-presentation.json` plus `zkpay-trusted-keys.json`. The presentation reveals only the six required fields, while its signed commitment list also contains four synthetic hidden fields. The private issuer key is never written. The command refuses to overwrite either output; remove or move both generated files before issuing another demo.

The first `verify` accepts the receipt and prints `VALID` with revealed fields. Running it again prints `INVALID: transaction ID already used` and exits nonzero. The verifier reads trusted Ed25519 public keys from `zkpay-trusted-keys.json` in the current directory, in this shape:

```json
{
  "keys": {
    "issuer-key-id": "64 hex characters containing a trusted 32-byte public key"
  }
}
```

The verifier uses the envelope key ID only to select a key from this local file. A key carried by the presentation is never trusted. It checks strict Ed25519 signatures, domain/version, field names and ordering, field sizes, required disclosures, successful status, and each revealed value/salt against its commitment. It rejects malformed and oversized JSON. The presentation input cap is 32 KiB and each value cap is 1 KiB.

Accepted transaction IDs are inserted into `verified_transaction_ids` in the local SQLite database. Its primary key makes concurrent reuse a single-winner operation. A second accepted presentation with the same transaction ID returns `INVALID: transaction ID already used`, including after reopening the database. Deleting or replacing this local database resets replay protection.

Successful output begins with `VALID` and contains only the revealed values, with control characters removed. Invalid output uses a fixed safe reason and does not echo untrusted values. The verifier has no logging framework and stores no field values or salts in its replay table; that table stores only transaction IDs.

## Tests

Tests cover altered values, wrong salts, forged signatures, unknown keys, missing required fields, duplicate and unknown names, non-success status, malformed and oversized inputs, concurrent transaction-ID reuse, restart persistence, and absence of hidden sentinel values/salts from presentation JSON, formatted output, and verifier storage.

## Limitations

- The presentation reveals field names and all commitment hashes, so it leaks which fields exist and the number of committed fields. Salted hashes make offline guessing of hidden low-entropy values harder while their salts remain undisclosed; this is not formal zero knowledge.
- Required fields disclose the transaction ID, amount, currency, recipient, timestamp, and status to every verifier receiving the presentation.
- The system does not prove provider truth by itself. This layer expects the issuer to have validated the simulated provider evidence before signing.
- Public key trust, rotation, revocation, durable issuer-key custody, and publication are operator responsibilities. The CLI configuration is local and its file must be protected.
- The demo/test data and keys are not real payment data or production credentials. No real payment provider, telecom gateway, SMS channel, network endpoint, or blockchain is used.
