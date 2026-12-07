---
name: aivsg-audit-storage
description: Use when changing SQLite persistence, JSONL audit output, report schemas, database queries, decision history, log integrity, retention, privacy, or data migration in the gateway.
---

# AIVSG Audit and Storage Engineering

## Storage contract

The current project writes structured reports to JSONL and stores decision history in SQLite. The documented SQLite decision record includes an input hash, decision, score, reasons, and timestamp. Verify the current schema and report shape before editing.

Audit records should support traceability without unnecessarily retaining the original scanned content.

## Data minimization

- Do not store raw scanned input by default.
- Never store API keys, authorization headers, or provider secrets.
- Prefer a stable cryptographic digest for input correlation where appropriate.
- Keep reasons and matched-pattern metadata bounded and review whether they reveal sensitive input fragments.
- Document retention and deletion behavior. Do not invent a retention guarantee if none exists.
- Treat audit files and databases as sensitive application data.

## SQLite safety

- Use parameterized SQL for every value.
- Keep connection and transaction lifetimes explicit.
- Preserve the existing query behavior and fetch-limit safeguards unless requirements change.
- Validate values before persistence; do not rely on SQLite affinity to sanitize malformed inputs.
- Add indexes only for measured query patterns.
- Test database creation, existing database compatibility, malformed reports, write failures, and concurrent access assumptions.

## JSONL safety

- Keep one valid JSON object per line.
- Preserve UTF-8 behavior and deterministic field types.
- Test strings containing newlines, tabs, quotes, control characters, and non-ASCII text.
- Avoid logging full exception payloads if they can contain secrets or input content.
- Consider partial-write and process-interruption behavior before promising atomicity.

## Schema evolution

Before changing stored fields or table layout:
1. Identify existing databases and persisted JSONL records that must remain readable.
2. Define the migration or backward-compatibility strategy.
3. Make the migration repeatable and safe to re-run where possible.
4. Provide a backup and rollback plan.
5. Test both an empty database and a fixture representing the previous schema.
6. Update query and report tests.

Do not introduce an ORM, migration framework, or external database without evidence that the current design cannot meet a stated requirement.

## Audit integrity and privacy

Treat audit output as security-sensitive. Ensure a user cannot inject extra JSONL records through embedded newlines. Verify that timestamps, decisions, scores, reasons, and hashes are normalized consistently. Do not claim tamper-proof or immutable logging unless cryptographic integrity and access controls actually support that claim.

## Required deliverable

For a storage change, explain:
- Data added, removed, or transformed.
- Privacy impact.
- Compatibility/migration impact.
- Query and index impact.
- Failure behavior.
- Tests run and remaining operational risks.
