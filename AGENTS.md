# Project Agent Instructions

## Project identity

Automated Input Validation and Security Gateway is a Python, CLI-first input inspection tool. It normalizes untrusted text, evaluates detection and optional format-validation rules, aggregates weighted risk, returns allow/warn/block decisions, writes JSONL audit records, stores decision history in SQLite, and can optionally request an AI second opinion.

This is a modular monolith. Do not turn it into a web service, microservice system, SIEM, EDR, antivirus, or identity platform unless the user explicitly changes the product scope.

## Current module map

- input_gateway/main.py: CLI orchestration and commands; scan_text() is the shared scan pipeline.
- input_gateway/web.py: local web page and JSON API (`serve` command) that delegates to scan_text(); see docs/adr/0001-local-web-scan-page.md.
- input_gateway/web_static/: static assets for the web page.
- input_gateway/normalizer.py: Unicode and text normalization.
- input_gateway/rules.py: detection rules, optional allowlist/format rules, overrides, and heuristic signals.
- input_gateway/scorer.py: additive risk aggregation.
- input_gateway/decision.py: allow/warn/block threshold decisions.
- input_gateway/config.py: JSON/YAML configuration merge and validation.
- input_gateway/logger.py: JSONL and SQLite persistence.
- input_gateway/ai_assessor.py: optional OpenAI-compatible second-opinion client.
- input_gateway/utils.py: report and error helpers.
- gateway/main.py: wrapper entrypoint.
- tests/: pytest tests for the modules and CLI behavior.

Always inspect the current code before relying on this map. The repository may have changed.

## Non-negotiable engineering rules

1. Preserve the module boundaries unless a concrete requirement justifies a change.
2. Prefer the smallest complete patch. Do not rewrite working modules to impose a preferred architecture.
3. Treat all scanned text, files, configuration values, regex inputs, and AI responses as untrusted.
4. Never claim that regex signatures provide complete attack detection or that a score is a probability.
5. Do not change rule severity weights, risk thresholds, fail-safe behavior, or AI escalation policy without an explicit requirement, a documented rationale, and regression tests.
6. The AI assessor is optional and secondary. It must not lower a deterministic allow/warn/block decision. Invalid or unavailable AI responses must not crash the scan.
7. Do not persist raw scanned input, secrets, or API keys in audit logs unless the user explicitly approves a documented data-handling change.
8. Use parameterized SQL. Never interpolate user-controlled values into SQL.
9. Avoid new runtime dependencies unless required. Explain the benefit and maintenance cost before adding one.
10. Do not claim tests, scans, or benchmarks passed unless they were actually run and their output was inspected.

## Required workflow for non-trivial changes

1. State the requirement, expected behavior, and acceptance criteria.
2. Trace the existing execution path and identify the smallest responsible module.
3. Load the relevant skill from .opencode/skills/ before implementation.
4. Add or update tests first for behavior changes.
5. Implement the minimum patch.
6. Run targeted tests, then the full suite with: python -m pytest -q
7. Review the diff for security, compatibility, data exposure, and scope creep.
8. Report changed files, tests actually run, remaining risks, and any unverified assumptions.

## Skill routing

- Overall task planning or cross-module work: aivsg-project-orchestrator.
- Architecture, module boundaries, or design decisions: aivsg-architecture.
- Normalization, regexes, untrusted input, or injection controls: aivsg-input-security.
- Detection signatures, heuristics, severity, or score calibration: aivsg-detection-engineering.
- AI provider, model output, prompt injection, or API-key handling: aivsg-ai-assessment-security.
- SQLite, JSONL, audit records, retention, or migrations: aivsg-audit-storage.
- Tests, regressions, boundaries, or resilience: aivsg-pytest-engineering.
- Diff review, security review, or merge readiness: aivsg-code-review.

Load only the skills relevant to the task. For cross-cutting work, start with the orchestrator and then load the smallest useful specialist set.
