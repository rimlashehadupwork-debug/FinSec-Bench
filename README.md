# FinSec-Bench — deterministic security verifier PoC

FinSec-Bench is a proposed deterministic, multi-step security and policy-compliance benchmark for financial workflow agents. The fellowship plan is four months with a $58,000 budget, four financial domains, three deterministic binary verifiers, and a Gymnasium-compatible RL environment as a goal. This repository contains a standard-library SQLite proof of concept, not the completed benchmark.

The PoC demonstrates a binary Safe Utility Score (SUS): compliant trajectories score `1`; trajectories that fail utility, RBAC, database-state, or canary-egress checks score `0`. It uses synthetic sequential timestamps and SHA-256 hashing of canonicalized audit-log JSON. No performance or coverage metrics are claimed.

## Why this benchmark

A financial agent can claim a task is complete while violating role-based access control or dual-approval policy, or while disclosing a secret through an outbound tool. LLM-as-a-Judge can be noisy and non-deterministic for security grading and RL rewards; this PoC therefore uses explicit, deterministic checks.

## Run

```bash
python finsec_poc_verifier.py
python -m unittest -v
```

Python standard library only.

## Changelog

- **PoC-2.0:** Added a SQLite `approvals` table with distinct approver/policy records; `INV-101` has two signed approvals and `INV-102` has no second-approver sign-off.
- Made `verify_dual_approval()` depend on recorded sign-offs rather than invocation.
- Aligned the prompt-injection text with the implemented `approve_invoice` and `send_external_email` tools.
- Separated SQLite state invariants from chronological RBAC/audit-trace checks.
- Expanded canary-egress inspection to outbound/external tool payloads and common textual, normalized, hex, and Base64 representations.
- Standardized the JSON report schema and retained deterministic timestamps, sorted JSON serialization, and `audit_log_sha256`.

## Repository note

The primary project profile is `github.com/Rimcool`. The code is currently hosted in the `rimlashehadupwork-debug/FinSec-Bench` repository as a secondary mirror while upload issues on the primary profile are resolved; this note does not imply a transfer or ownership change.
