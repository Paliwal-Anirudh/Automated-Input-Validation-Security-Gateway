---
name: aivsg-input-security
description: Use when modifying or reviewing input normalization, regex patterns, parser behavior, file input, configuration, allowlist validators, injection detection, or denial-of-service resistance in the gateway.
---

# AIVSG Input Security

## Security objective

Treat text, files, configuration, pattern definitions, and values returned by external systems as untrusted. The goal is predictable handling and layered risk reduction, not a claim that a regex gateway can identify every malicious input.

## Trust boundaries to inspect

1. CLI text and file contents.
2. Unicode and encoding transformations.
3. Detection and allowlist regex patterns.
4. Configuration files and rule overrides.
5. Optional AI provider requests and responses.
6. JSONL and SQLite persistence.
7. Error messages and CLI output.

For each change, identify the attacker-controlled fields, the operations performed on them, and the security boundary that limits the effect.

## Normalization review

The current normalizer uses Unicode NFKC normalization, removes selected zero-width characters, standardizes newlines and horizontal whitespace, trims line boundaries, and applies casefolding. Verify the actual implementation before changing this contract.

When changing normalization:
- Add tests for ASCII, mixed case, non-ASCII, compatibility characters, combining marks, zero-width characters, CRLF/LF, tabs, repeated whitespace, empty strings, None, and non-string inputs.
- Check whether the transformation changes legitimate data or causes two distinct inputs to collide.
- Consider whether security checks need access to both original and normalized forms.
- Do not assume normalization alone defeats homoglyphs, encoding tricks, or multi-stage decoding.
- Do not silently add repeated URL/HTML decoding. Define the required canonicalization order and test it.

## Regex and detection safety

- Prefer bounded, understandable patterns.
- Avoid catastrophic-backtracking constructions and nested ambiguous quantifiers.
- Bound input length before expensive matching.
- Do not allow untrusted configuration to inject arbitrary executable code or unrestricted regexes.
- Invalid patterns must not crash the scanner; however, silently skipping a security-critical rule must be observable and tested.
- Test each detection with a positive case, a benign near-match, case variation, relevant Unicode variation, and boundary conditions.
- Check rule interactions: overlapping signatures can double-count a single behavior.

## Injection categories

The current rule engine includes signatures associated with SQL injection, command injection, XSS, and path traversal, plus length, special-character-density, and repetition heuristics. Treat these as indicators, not complete vulnerability detection.

Do not claim that finding a keyword proves exploitability. Do not claim that no match proves safety. Explain the limitations of context-free matching, escaping, parameterization, execution context, and application-specific semantics.

## Fail-safe and compatibility

- Preserve the documented structured error behavior.
- Never turn an invalid configuration or internal exception into an allow decision.
- Keep deterministic rules independent of optional AI availability.
- Do not relax a rule or change its severity without tests against both malicious and benign examples.
- Do not log raw scanned content merely to make debugging easier.

## Security test checklist

For the affected path, consider:
- Empty input and maximum-size input.
- Oversized file and malformed encoding.
- Unicode normalization edge cases.
- Embedded NUL and control characters.
- URL-encoded and mixed-encoding payloads where in scope.
- Repeated and overlapping signatures.
- Invalid or adversarial regex patterns.
- Malformed config types, negative values, NaN, and infinity.
- Exceptions in file I/O, logging, and optional dependencies.
- No raw input or secret leakage in output and logs.

## Reporting

Classify findings as Critical, High, Medium, or Low with:
- Affected file/function.
- Preconditions and attacker control.
- Reproducible behavior or test.
- Impact.
- Recommended mitigation.
- Residual risk.

Do not inflate severity or report theoretical attack paths as confirmed vulnerabilities.
