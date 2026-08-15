# CarbonLedger NG

A tamper-evident carbon credit registry prototype, built to explore a specific,
named problem: Nigeria has the potential to generate up to 2 billion tonnes of
carbon credits annually by 2030 (a $30-50B market opportunity), but currently
captures only a small fraction of that value — largely because of a shortage
of local technical expertise to build the systems that make carbon markets
*trustworthy*: MRV (Measurement, Reporting, Verification) pipelines, fraud
prevention, and double-counting protection.

This is a working prototype of that trust layer, not a pitch deck. It's a
from-scratch Rust implementation demonstrating three specific integrity
guarantees a real carbon registry needs:

1. **A credit can never be double-counted.** Once retired, a credit's status
   can never move backward — enforced structurally, not just by a UI rule.
2. **No single actor can mint and approve their own supply.** Project
   developers cannot verify their own projects — role separation is a fraud
   control, not just access control.
3. **The full history is tamper-evident.** Every event (registration,
   issuance, transfer, retirement) is chained via SHA-256 hashes, so editing
   or deleting any past record breaks the chain and is detectable.

## Why this design

Carbon market fraud in practice usually isn't exotic — it's mundane: the same
land claimed by two "different" projects, a developer and their compliant
verifier rubber-stamping each other's work, or a credit quietly resold after
it's already been retired. This prototype targets exactly those three
failure modes, plus a lightweight rule-based anomaly flagger (geographic
overlap between claimed project sites, and verifier-developer concentration)
that surfaces suspicious patterns for human review rather than silently
auto-approving or auto-blocking.

## Run it

```bash
cargo run      # runs an end-to-end demo: register → verify → issue →
               # transfer → retire → attempt double-retire (rejected) →
               # attempt self-verification (rejected) → tamper with a past
               # ledger entry (detected)
cargo test     # runs the ledger's integrity test suite
```

## Architecture

```
src/
  ledger.rs     - the hash-chain core: LedgerEntry, verify_chain(), tests
  models.rs     - User/Role, Project, Credit, and the RBAC permission checks
  anomaly.rs    - rule-based fraud flagging (geo overlap, verifier concentration)
  registry.rs   - orchestrates the three above into the actual workflow
  main.rs       - CLI demo walking through the full lifecycle
```

`ledger.rs` is the piece worth reading first — it's the actual integrity
guarantee, independent of any framework. Everything else is workflow built
on top of it.

## What's intentionally out of scope for this prototype

This is a portfolio-scoped prototype, not a production system. Built to prove
the integrity model cleanly rather than to be deployment-ready. Honest next
steps for a production version:

- **Persistence.** Currently in-memory. A production version would persist
  `projects`, `credits`, and `ledger_entries` in Postgres, with the ledger's
  `entry_hash`/`prev_hash` columns indexed and the credit `status` column
  constrained so a retired credit is enforced as immutable at the database
  layer too, not just in application code.
- **A REST API.** The registry logic here is framework-agnostic on purpose,
  so it can sit behind Actix-web, Axum, or any other framework without
  rewriting the core.
- **Real authentication.** `User` here is a plain struct for demo purposes;
  production would need password hashing (Argon2/bcrypt) and JWT-based
  sessions, with roles enforced server-side on every request, not just
  client-side.
- **On-chain anchoring (optional).** The hash chain here gives the same
  tamper-evidence guarantee as a blockchain without needing a distributed
  network. A production version could optionally anchor periodic chain
  checkpoints to a public testnet (e.g. Polygon) for external auditability,
  without needing every event to be an on-chain transaction.
- **Real geospatial checks.** The overlap check here is a simple Euclidean
  approximation for demo purposes; production would use a proper geospatial
  library (e.g. `geo`) and real project boundary polygons, not single points.

## Context

Built after reading about the technical talent gap limiting Nigeria's
participation in the global carbon market, and Nigeria's recent entry into
the global carbon market framework. This project is an attempt to contribute
to closing that gap from the systems/security side rather than the
climate-science side.
