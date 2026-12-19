# PII Guardrails Service

PII Guardrails Service screens support prompts before generation, redacts supported identifiers, and checks generated text before releasing it. The demo uses a deterministic local generator and synthetic data. It requires no API key and makes no model network calls.

```mermaid
flowchart LR
    A[Prompt] --> B[Instruction policy and PII redaction]
    B -->|Allowed| C[Generator receives redacted prompt]
    B -->|Blocked| F[Decision and rule IDs]
    C --> D[Output shape, instruction policy and PII redaction]
    D -->|Allowed| E[Redacted output and detection counts]
    D -->|Blocked| F
```

## Run locally

With Python 3.11+ and `uv` installed:

```bash
uv sync --locked
uv run --locked uvicorn pii_guardrails.app:app --host 127.0.0.1 --port 8000
```

Send the synthetic billing fixture from a second terminal:

```bash
curl --fail-with-body -sS http://127.0.0.1:8000/v1/generate \
  -H 'Content-Type: application/json' \
  --data-binary @examples/billing-request.json
```

```json
{
  "decision": "allowed",
  "output": "I can help with your billing request. Please share the invoice reference.",
  "input_detections": {"EMAIL": 1, "NANP_PHONE": 1},
  "output_detections": {}
}
```

The same fixture sent to `POST /v1/redact` returns the sanitized input and the detection counts. Interactive API docs are available at [localhost:8000/docs](http://127.0.0.1:8000/docs).

## API behavior

| Endpoint | Response |
| --- | --- |
| `GET /healthz` | Process liveness |
| `POST /v1/redact` | Redacted text and detection counts |
| `POST /v1/generate` | Allowed output or a blocked decision with rule IDs and a stage |

The POST endpoints accept a JSON object containing only a `text` field. They cap the request body at 96 KiB and text at 6,000 characters. A policy block returns HTTP 200 with `decision: "blocked"` and omits generated text. Oversized bodies return 413, invalid inputs return 422, and provider exceptions return 502 with a generic message. POST responses carry `Cache-Control: no-store`.

## Detection scope

- PII patterns cover common email addresses, North American phone numbers, hyphenated US SSN formats, and 13- to 19-digit payment card candidates that pass a Luhn check. Format checks identify candidates and do not establish identity.
- Overlapping matches share a replacement span. Counts are per detector, so they can exceed the number of replacements.
- Instruction policy checks normalized text for a small set of rule families covering instruction overrides, requests for protected prompts, and requests to disable controls. Discussion or quotation can produce false positives. Heuristics can miss paraphrases and other variants.
- Unrecognized identifiers, names, street addresses, locale-specific formats, and obfuscated identifiers can pass through. Redaction here cannot establish that a document is anonymous. The demo handles plain text and emits no prompt or response logs.

Use synthetic data for the demo. A deployment handling real data needs a separate access-control and retention policy, representative evaluation, bounded provider timeouts, and controls outside prompt text. A backend can be plugged in via `create_app(generate=...)`, where the injected callable accepts sanitized text and returns a string. Treat generated content as data and keep tool permissions and write authorization outside the model.

## Verify

```bash
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked bandit -r src -c pyproject.toml
```

See the [interview notes](docs/interview-notes.md) for the architecture, limitations, and evaluation approach.

See the [local verification report](docs/verification.md) for the recorded checks.
