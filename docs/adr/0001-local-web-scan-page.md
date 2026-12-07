# ADR 0001: Local web scanning page

## Context

The project owner requested a web page for scanning input. The gateway was CLI-only, and AGENTS.md disallows a web service unless the product scope changes explicitly. This request is that explicit scope change, limited to a local interface over the existing pipeline.

## Options considered

1. Keep the tool CLI-only. Rejected because it does not meet the requirement.
2. Separate frontend framework (for example Next.js) calling the Python engine. Rejected because it adds a second runtime, a build step, and many dependencies for one page.
3. Standard-library `http.server` inside the package that serves static assets and a small JSON API. Chosen.

## Decision

- `input_gateway/main.py` exposes `scan_text()`, the pipeline previously inlined in `run_scan`. The CLI and web paths call it, so decisions, AI escalation, and persistence stay identical.
- `input_gateway/web.py` adds the `serve` command. It uses fixed routes with no filesystem path joining, accepts only JSON, caps the body at `max_input_chars * 6 + 1 KiB` before reading, sets a 10 s socket timeout, and uses a lock to serialize JSONL and SQLite writes. Every error returns the existing fail-safe `block` report, and internal exception details are not echoed to clients.
- Responses carry `nosniff`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy`, and an enforcing CSP (`default-src 'self'`). Static assets have no third-party requests.
- No new runtime dependencies. Rule weights, thresholds, and AI policy are unchanged.

## Trade-offs and risks

- No authentication. The default bind address is `127.0.0.1`. Binding wider exposes scanning and decision history (hashes, scores, and reasons, never raw input) to anyone who can reach the port.
- `ThreadingHTTPServer` suits local, low-volume use, not internet-facing production traffic.

## Tests and rollback

`tests/test_web.py` covers static serving and headers, path traversal, allow and block decisions, request validation (415, 400, 413), body caps, settings without credentials, history limits, no raw input in logs, and generic 500s. To roll back, remove `web.py`, `web_static/`, and the `serve` subparser. `scan_text()` is behavior-preserving and can stay.
