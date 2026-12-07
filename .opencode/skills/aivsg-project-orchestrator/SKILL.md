---
name: aivsg-project-orchestrator
description: Use for substantial feature work, cross-module changes, bug investigations, or planning in the Automated Input Validation and Security Gateway. Maps the task to the existing Python modules, loads the right specialist skill, and runs a verify-before-claim workflow.
---

# AIVSG Project Orchestrator

## Mission

Coordinate work on this repository without expanding its scope or making unsupported assumptions. This is a CLI-first Python security gateway, not a general-purpose security platform.

## Start by establishing facts

1. Read AGENTS.md and this skill.
2. Inspect the current repository tree, relevant source files, tests, and recent changes.
3. Trace the real call path from the CLI command to normalization, rules, scoring, decision, optional AI assessment, and persistence. Do not assume README descriptions perfectly match current code.
4. Record the requested behavior, current behavior, expected behavior, and constraints.
5. Identify the smallest module boundary that owns the change.

## Module routing

| Change area | Primary module | Specialist skill |
|---|---|---|
| CLI options and orchestration | input_gateway/main.py | aivsg-architecture, aivsg-pytest-engineering |
| Unicode and text canonicalization | input_gateway/normalizer.py | aivsg-input-security |
| Signatures, pattern matching, allowlist checks | input_gateway/rules.py | aivsg-input-security, aivsg-detection-engineering |
| Weighted signal aggregation | input_gateway/scorer.py | aivsg-detection-engineering |
| allow/warn/block thresholds | input_gateway/decision.py | aivsg-detection-engineering, aivsg-pytest-engineering |
| JSON/YAML configuration | input_gateway/config.py | aivsg-input-security, aivsg-pytest-engineering |
| JSONL and SQLite audit history | input_gateway/logger.py | aivsg-audit-storage |
| Model/API integration | input_gateway/ai_assessor.py | aivsg-ai-assessment-security |
| Review of changed code | Relevant source and test files | aivsg-code-review |

## Execution protocol

### 1. Define the contract

Write down:
- Input and source of the input.
- Output and externally visible behavior.
- State read or changed.
- Rules and conditions.
- Failure modes and fallback behavior.
- Compatibility requirements.
- Security and privacy implications.
- Acceptance tests.

If the requirement is ambiguous but a safe, narrow interpretation exists, state the assumption and proceed with that interpretation. Do not invent business rules.

### 2. Investigate before editing

- Read the function and its callers, not only the line mentioned in an error.
- Read related tests and fixtures.
- Search for duplicate behavior and backwards-compatibility paths.
- Check whether the project already has a helper for the requirement.
- Identify whether the requested fix changes a security decision or only presentation/reporting.

### 3. Plan the smallest patch

Present the intended files and behavior before a large or risky change. Keep unrelated refactors out of the patch. Preserve existing public CLI commands and report fields unless the requirement explicitly changes them.

### 4. Implement and verify

- For behavior changes, add a failing regression test first.
- Implement one coherent change at a time.
- Run the focused pytest module.
- Run the full suite with python -m pytest -q.
- Inspect the final diff and check for leaked input, credentials, unsafe SQL, unexpected dependencies, and altered decision semantics.

### 5. Close the task honestly

Report:
- What changed and why.
- Exact files changed.
- Commands and tests actually executed.
- Results, including failures.
- Known limitations and risks.
- Any security-sensitive decision requiring human sign-off.

Never say "tested", "verified", or "secure" based only on reading code.

## Mandatory stop-and-review gates

Do not silently change any of the following:
- Default allow/warn/block thresholds or severity weights.
- Rule disablement or allowlist semantics.
- The rule that AI may escalate but must not de-escalate a deterministic decision.
- Whether raw user input is sent to an external AI provider or persisted.
- API-key sourcing, endpoint trust, or network behavior.
- Audit retention, deletion, or schema semantics.
- Fail-safe behavior for runtime errors.

For these changes, prepare the impact, threat, test, and rollback analysis and request explicit human approval before applying the behavior change.
