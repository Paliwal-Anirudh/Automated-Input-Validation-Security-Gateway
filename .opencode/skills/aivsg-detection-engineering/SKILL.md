---
name: aivsg-detection-engineering
description: Use when adding, tuning, removing, tagging, or evaluating gateway detection rules, heuristics, severity weights, risk aggregation, decision thresholds, or detection-quality metrics.
---

# AIVSG Detection Engineering

## Mission

Improve detection usefulness while controlling false positives, false negatives, duplicate signals, and unexplained policy changes.

A signature match is evidence of a pattern, not proof of a successful attack. An allow decision means no configured rule crossed the current policy threshold, not that the input is guaranteed safe.

## Understand the existing model

The current design separates:
- Rule hit: rule identifier, severity, severity weight, score, reason, matched pattern, and tags.
- Score: additive aggregation of hit scores.
- Decision: allow, warn, or block using configured thresholds.
- Optional AI recommendation: a secondary opinion that may escalate but must not de-escalate the deterministic outcome.

The documented defaults are low=0.33, medium=0.55, high=1.75; warn threshold=0.55 and block threshold=1.75. Confirm the live configuration and code before relying on these values.

Never call these weights calibrated probabilities. Never call the aggregate score model confidence.

## Rule development workflow

1. State the attack or abuse behavior the rule is intended to indicate.
2. Define the input context and why a text-level signature is appropriate.
3. Give the rule a stable, unique identifier and meaningful category tags.
4. Define severity with a written rationale. Do not set severity solely because a string looks alarming.
5. Add positive examples that should match.
6. Add benign near-misses that must not match.
7. Add tests for case, whitespace, encoding/Unicode, and boundary behavior when relevant.
8. Check overlap with existing rules and whether the same event will be counted more than once.
9. Run the full test suite and document known blind spots.

## Detection-quality evaluation

For any material rule or threshold change, build a labelled corpus containing:
- Representative malicious or policy-violating inputs.
- Benign inputs from realistic usage.
- Borderline inputs that resemble attack syntax in legitimate contexts.
- Evasive variants that test the rule's stated scope.

Measure, where labels exist:
- True positives and false positives.
- True negatives and false negatives.
- Precision and recall.
- Per-rule and per-category behavior.
- Changes in allow/warn/block distribution.
- Overlap and score contribution from multiple rules.

Do not publish accuracy, precision, recall, or detection-rate claims without a documented dataset, label process, evaluation date, and reproducible calculation.

## Score and threshold changes

Before changing weights or thresholds:
1. Capture the current behavior as a baseline.
2. Explain the policy trade-off between false positives and false negatives.
3. Evaluate a representative labelled corpus.
4. Inspect threshold boundary cases just below, exactly at, and just above each threshold.
5. Test malformed, negative, NaN, and infinite values.
6. Compare the resulting decision distribution with baseline.
7. Document the reason and require human approval before applying the policy change.

Remember that additive scoring can amplify overlapping patterns. Do not add a second score contribution for the same underlying behavior without an explicit rationale.

## Heuristics

Length, special-character density, and repetition are coarse signals. They can flag benign inputs such as code, markup, encoded data, or long documents. Measure false positives before increasing their severity.

## Rule tags and mappings

Use tags consistently and only when they accurately describe the signal. Map to MITRE ATT&CK or another taxonomy only when the rule's behavior supports that mapping. A tag is metadata, not proof of technique attribution.

## Required deliverable

For a new or changed rule, provide:
- Threat behavior and scope.
- Rule ID, patterns, severity, score impact, and tags.
- Positive and negative test cases.
- Overlap analysis.
- Evaluation results or a clear statement that no labelled corpus exists.
- Limitations and known bypass classes.
