---
name: aivsg-code-review
description: Use whenever reviewing a Python diff, commit, pull request, security change, or asking whether code in this gateway is correct, safe, or ready to merge.
---

# AIVSG Code Review

## Review posture

Review for defects, not style preferences. Read the changed code, surrounding callers, tests, and relevant configuration. Prioritize exploitable security issues, incorrect decisions, data loss, privacy leaks, and regressions.

Do not assume a change is correct because it is small, AI-generated, or accompanied by passing tests.

## Review order

1. Input trust boundaries and validation.
2. Allow/warn/block correctness and fail-safe behavior.
3. AI escalation-only invariant and strict model-response validation.
4. Secret handling and external data transfer.
5. Audit-data minimization and log integrity.
6. SQLite query safety and schema compatibility.
7. Error handling and resource cleanup.
8. Backwards compatibility of CLI options, configuration, and report fields.
9. Test adequacy and maintainability.

## Gateway-specific checks

- Does normalization introduce collisions or bypasses?
- Can a regex cause excessive backtracking or crash a scan?
- Can malformed configuration weaken or disable a security control?
- Can one input generate duplicate score contributions?
- Are severity, score, confidence, and decision kept distinct?
- Can a malformed or unavailable AI response change a deterministic decision?
- Can AI output de-escalate a decision?
- Is scanned text or a secret written to JSONL, SQLite, console output, or exception messages?
- Is SQL parameterized?
- Are user-controlled file paths and output paths handled safely?
- Does a runtime failure accidentally become allow?
- Are new dependencies and external network calls justified?

## Finding format

For each finding, provide:
- Severity: Critical, High, Medium, Low, or Informational.
- File and function, with line numbers when available.
- Concrete trigger or precondition.
- Impact.
- Evidence from the code or a reproducible test.
- Recommended fix.

Separate confirmed defects from questions and hardening opportunities. Do not report unsupported hypothetical risks as confirmed vulnerabilities.

## Verdict

- BLOCK: confirmed critical/high defect, unsafe decision behavior, secret exposure, or important regression.
- CHANGES REQUESTED: material medium issue, missing security regression coverage, or unresolved compatibility risk.
- APPROVE WITH NOTES: no blocking defect, only bounded non-blocking improvements.
- APPROVE: no material finding after the review scope was checked.

A clean review means no issue was found in the reviewed scope. It does not certify the entire gateway as secure.

## Final review summary

State the reviewed commit/diff, files inspected, findings by severity, tests and tools actually run, and review limitations. If the diff or test output was unavailable, say so directly.
