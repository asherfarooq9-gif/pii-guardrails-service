# Interview notes

## Project summary

I built a FastAPI service that sits between a plain-text support application and a model backend. It checks the incoming prompt, strips supported PII before the backend sees it, and validates generated text before returning it. The repository runs end to end with a deterministic local backend and synthetic fixtures.

## Walk through one request

1. Read the HTTP body under a byte limit and validate a strict JSON schema.
2. Run the instruction policy and detect PII. Return rule IDs if the input is blocked.
3. Pass sanitized text to the generator. Convert an exception into a generic provider failure.
4. Reject malformed, empty, or oversized output. Apply the instruction policy again and redact supported PII in allowed output.
5. Return the decision and detection counts. The public response for a policy block omits the matched text and generated output.

When configured, bearer authentication runs before body reads. A streaming read deadline bounds upload handling, and a separate generation deadline cancels cooperative async adapters. Each process rejects new generation requests immediately when its provider slots are full.

## Decisions to explain

| Decision | What I would discuss |
| --- | --- |
| Regex and deterministic rules | Predictable behavior and cheap offline tests. Limited entity coverage and inevitable false positives. |
| Separate input and output checks | The input boundary limits provider exposure. The output boundary still matters because the model can independently emit sensitive content or policy-triggering instructions. |
| Callable backend | Dependency injection makes it possible to inspect exactly what the backend received and exercise both blocked and allowed responses without credentials. |
| Typed replacements | Placeholders retain the category and surrounding context without preserving the original value. Overlaps use a generic placeholder. |
| Body and character limits | The body limit applies before JSON decoding. The character limit constrains the policy engine and output shape. |

## What would I measure next?

- On labeled examples, calculate precision and recall per PII category and report the labeled sample size. Keep a separate slice for valid references that resemble phone or card numbers.
- Measure the policy block rate on benign support traffic and the decision rate on labeled policy cases. Include quotations, multilingual input, and formatting variation where representative of users.
- Check residual PII after redaction and verify that blocked input never invokes the model. Redaction quality and policy outcomes should have separate scorecards.
- When a real backend is configured, distinguish policy latency from provider latency and record timeout and failure rates without logging raw prompts.

The repository's passing tests demonstrate behavior on synthetic fixtures. They do not estimate detection accuracy or throughput on real traffic.

## CV wording

Built an offline-testable FastAPI guardrails service with input and output PII redaction, configurable model integration, deterministic instruction-policy checks, and bounded request handling.
