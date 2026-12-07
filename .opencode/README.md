# AIVSG OpenCode Skills

This directory contains project-specific OpenCode skills for the Automated Input Validation and Security Gateway.

## What was added

Eight focused skills were created for this repository:

| Skill | Use it for |
|---|---|
| aivsg-project-orchestrator | Task decomposition, module routing, implementation and verification loop |
| aivsg-architecture | Module boundaries, component design, architecture decisions |
| aivsg-input-security | Normalization, untrusted input, regex safety, injection resistance |
| aivsg-detection-engineering | Rule design, detection quality, severity and score calibration |
| aivsg-ai-assessment-security | AI second opinion, prompt injection, response validation, secrets and privacy |
| aivsg-audit-storage | SQLite, JSONL, audit integrity, data minimization and retention |
| aivsg-pytest-engineering | TDD, regression tests, edge cases and failure-path testing |
| aivsg-code-review | Focused Python review, security findings and merge verdicts |

## How OpenCode discovers them

Keep the directory structure intact:

~~~text
.opencode/
  README.md
  THIRD_PARTY_NOTICES.md
  skills/
    aivsg-project-orchestrator/SKILL.md
    aivsg-architecture/SKILL.md
    aivsg-input-security/SKILL.md
    aivsg-detection-engineering/SKILL.md
    aivsg-ai-assessment-security/SKILL.md
    aivsg-audit-storage/SKILL.md
    aivsg-pytest-engineering/SKILL.md
    aivsg-code-review/SKILL.md
~~~

Each skill uses the Agent Skills SKILL.md format and is intended to be invoked by OpenCode when a task matches its description. The root AGENTS.md provides project context and routing guidance.

## Example requests

- "Trace the scan pipeline and propose the smallest architecture change."
- "Review the normalization and rule engine for Unicode bypasses and regex denial-of-service risks."
- "Add a new rule with positive, negative, and boundary tests. Do not change the score thresholds."
- "Evaluate whether this detection rule creates false positives and design a labelled test corpus."
- "Review the AI assessor for prompt injection, response parsing, secret exposure, and fail-safe behavior."
- "Add an audit field without logging the raw input. Check JSONL and SQLite compatibility."
- "Review this diff and give blocking findings before non-blocking suggestions."

## Operating principle

The skills guide analysis and implementation. They do not execute tests by themselves, replace repository code, or certify the product as production-ready. The agent must inspect the actual code and report only verification it performed.

## Upstream basis

These skills adapt selected engineering methods from alirezarezvani/claude-skills. They are narrowed to this project's Python CLI architecture and do not copy the upstream helper scripts or unrelated skill catalogue. See THIRD_PARTY_NOTICES.md.
