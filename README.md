# ZKPay Campus

Private, everyday Zcash payments for university communities in Kenya.

ZKPay Campus is a mobile wallet that makes Zcash shielded transactions feel as simple as scanning a QR code — privacy by default, no blockchain knowledge required, and built to keep working on unreliable campus internet.

> **Status:** Pre-build. This repository currently contains the project's architecture, technical approach, and grant proposal documentation. Active development begins on funding approval — see [Zcash Community Grants application](#funding) below.

## The problem

Zcash has strong privacy technology, but very little real-world, everyday usage. Most exposure to Zcash is on exchanges or as a trading asset. Existing wallets still expect users to understand addresses, transaction types, and fee mechanics — friction that discourages regular use, especially for non-technical users like students who just want to pay for lunch.

In Kenyan university settings, students move money constantly for food, rent-sharing, transport, and small services — almost entirely through mobile money systems like M-Pesa, which offer no privacy by default.

## The solution

A lightweight, non-custodial Android wallet:

- **QR-based send/receive** — built on the ZIP-321 payment URI standard, for interoperability with other Zcash wallets
- **Shielded by default** — every payment uses the Zcash shielded pool; sender, receiver, and amount are hidden via zk-SNARKs at the protocol level
- **Offline transaction signing** — transactions can be signed locally without connectivity, and broadcast once a connection returns
- **Non-custodial relay backend** — broadcasts signed transactions only; never holds funds or keys

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full technical design.

## Why this matters beyond the pilot

The hardest technical problem in this system — and the one most relevant to the wider Zcash ecosystem — is **witness staleness on offline rebroadcast**: if a transaction is signed offline and the chain advances before broadcast, the note's Merkle witness may no longer be valid, requiring re-validation or re-signing before resubmission. This pattern is documented as a first-class technical concern throughout the project (see architecture doc) and is intended as a reusable contribution for other low-connectivity Zcash deployment contexts, not just this app.

## Tech stack

| Layer | Tooling |
|---|---|
| Mobile | Flutter / React Native, Android-first |
| Shielded tx construction | [`librustzcash`](https://github.com/zcash/librustzcash) (Rust FFI) |
| Chain sync | [`lightwalletd`](https://github.com/zcash/lightwalletd) |
| QR payments | ZIP-321 payment URIs |
| Key storage | Platform-native encrypted storage (Android Keystore) |
| Relay backend | Node.js or Rust |

## Repository structure

## Prototype

A simulated [receipt verification prototype](docs/PROTOTYPE.md), separate from the Zcash wallet proposal. No Zcash integration or real zero-knowledge proofs.
