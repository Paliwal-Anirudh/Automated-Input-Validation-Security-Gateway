---
name: aivsg-pytest-engineering
description: Use when adding features, fixing bugs, changing security behavior, testing boundaries, increasing regression coverage, or validating resilience in this Python pytest project.
---

# AIVSG Pytest Engineering

## Test baseline

The project's documented test command is:

~~~bash
python -m pytest -q
~~~

Inspect the existing test layout and fixture conventions before creating new test infrastructure. Do not claim the baseline passes unless you executed it.

## Red-green-refactor

For behavior changes:
1. Write a focused failing test that captures the requested behavior.
2. Run that test and confirm it fails for the expected reason.
3. Implement the smallest code change.
4. Run the focused test and confirm it passes.
5. Refactor only while the relevant tests remain green.
6. Run the full suite.

Do not write tests that merely duplicate implementation details. Assert externally meaningful behavior and security invariants.

## Test matrix for this gateway

Choose relevant cases for the changed module.

### Normalization
- None, empty and non-string values.
- Mixed case, tabs, spaces, CRLF/LF.
- Unicode NFKC compatibility forms.
- Zero-width characters and combining marks.
- Legitimate multilingual text.
- Inputs that normalize to the same or different values.

### Rules
- One positive case for each signature.
- Benign near-matches and code samples.
- Case and whitespace changes.
- Repeated, overlapping, and partially malformed patterns.
- Invalid regex handling.
- Optional allowlist validation with valid and invalid values.
- Large inputs and boundary lengths.

### Scoring and decisions
- No hits, one hit, multiple hits, and malformed hit objects.
- Missing, string, negative, NaN, and infinite scores.
- Values below, exactly at, and above warn/block thresholds.
- Threshold ordering and invalid threshold configuration.
- No accidental de-escalation.

### Configuration
- Missing file, unreadable file, malformed JSON/YAML.
- UTF-8 BOM.
- Wrong types, empty values, negative values, and out-of-range timeout.
- Legacy override compatibility.
- Environment-variable secret resolution without exposing the secret.

### AI assessor
- Mock HTTP responses; never call a live provider from unit tests.
- Disabled path, timeout, HTTP failure, malformed JSON, invalid decisions.
- Missing fields, unusual response content shape, and malformed confidence.
- AI recommendation cannot lower deterministic decision.
- Secrets and raw inputs do not leak into logs/errors.

### Audit storage
- JSONL line validity and Unicode round-trip.
- SQLite initialization and persistence.
- Malformed report fields.
- SQL metacharacters as values.
- Fetch-limit boundaries.
- Write failure and database compatibility.

### CLI and resilience
- Valid text and file paths.
- Missing/unreadable files.
- Configuration failure.
- Logging failure.
- Structured error output and exit behavior.
- Wrapper entrypoint delegates consistently.

## Test design principles

- Use pytest parametrization for compact boundary matrices.
- Use temporary directories and isolated SQLite files.
- Use monkeypatch or mocks for network, filesystem failures, environment variables, and time.
- Keep tests independent of execution order.
- Use deterministic fixtures and explain why each malicious sample should match.
- Add property-based testing only when it materially improves coverage and the dependency is approved.
- Treat coverage as a diagnostic, not proof of correctness. Critical security decisions need meaningful assertions.

## Completion criteria

A change is not complete merely because one test passes. Run focused tests, then the full suite. Report skipped tests, warnings, environment limitations, and failures. Add a regression test for every fixed defect where practical.
