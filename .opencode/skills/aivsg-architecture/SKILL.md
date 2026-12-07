---
name: aivsg-architecture
description: Use when changing module boundaries, the scan pipeline, CLI orchestration, data contracts, persistence interfaces, or making architecture decisions for this Python security gateway.
---

# AIVSG Architecture

## Current architectural constraint

Treat the application as a modular monolith with a CLI-first interface. The modules already separate orchestration, normalization, rule evaluation, score aggregation, decisions, configuration, audit persistence, and optional AI assessment.

Do not introduce microservices, a web API, queues, a second database, or a plugin runtime merely because a generic architecture guide lists them as options. Require a demonstrated user need and a documented trade-off.

## First action: map the current flow

Confirm the actual code path and data structures. The intended conceptual flow is:

~~~text
CLI command
   |
   v
Input acquisition and size/config checks
   |
   v
Normalization
   |
   v
Rule evaluation
   |
   v
Risk aggregation
   |
   v
Deterministic allow / warn / block decision
   |
   +---- optional AI second opinion (bounded; escalation only)
   |
   v
Structured report
   |
   +---- JSONL audit record
   +---- SQLite decision history
   |
   v
CLI output / exit behavior
~~~

If the code differs, document the difference rather than forcing it to match this diagram.

## Boundary rules

- CLI orchestration belongs in main.py; do not duplicate business rules in argument handlers.
- Normalization should be deterministic and testable independently of detection rules.
- Rule evaluation should emit structured hits, not make final policy decisions.
- Scoring aggregates signals; decision.py owns threshold comparisons.
- Configuration parsing and validation belong in config.py. Do not read environment variables throughout unrelated modules.
- Persistence belongs in logger.py. Keep SQL and file-writing concerns out of the rule engine.
- The AI client belongs in ai_assessor.py and must remain optional.
- The gateway wrapper should delegate rather than duplicate implementation.

## Data contracts

Before changing a report, rule-hit, configuration, or CLI response shape:
1. Search all producers and consumers.
2. Identify tests, persisted records, and README examples that depend on it.
3. Decide whether the change is additive, breaking, or a migration.
4. Add compatibility handling only when an actual legacy contract exists.
5. Add tests that verify both the new behavior and required compatibility.

Keep risk score, severity, confidence, and decision as separate concepts. A score is not a probability; AI confidence is not the deterministic risk score.

## Architecture decision record

Write a short ADR for changes that affect module boundaries, external network calls, persistence, configuration contracts, or decision policy. Include:
- Context and requirement.
- Options considered, including keeping the current design.
- Chosen option and why.
- Trade-offs and risks.
- Test and rollback plan.

## Default design preference

Prefer the simplest design that satisfies measured requirements:
- Pure functions for normalization, rule evaluation, scoring, and decision logic where practical.
- Explicit data passed across boundaries.
- Clear error contracts.
- Standard-library functionality where it is sufficient.
- Deterministic unit tests.
- Observable but privacy-conscious audit output.

Do not optimize for hypothetical scale. Measure actual bottlenecks before adding caches, concurrency, complex indexing, or infrastructure.
