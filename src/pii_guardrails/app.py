from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from pii_guardrails.policy import MAX_BODY_BYTES, redact
from pii_guardrails.service import (
    AllowedResult,
    BlockedResult,
    Generator,
    Prompt,
    ProviderUnavailable,
    RedactedResult,
    demo_generator,
    review,
)


class BodyLimit:
    """Bound actual request bytes before FastAPI parses JSON."""

    def __init__(self, app: ASGIApp, limit: int) -> None:
        self.app = app
        self.limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.limit:
                response = JSONResponse(
                    {"detail": "Request body too large"},
                    status_code=413,
                    headers={"Cache-Control": "no-store"},
                )
                await response(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            payload = bytes(body)
            body.clear()
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send_no_store(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {
                    **message,
                    "headers": [*message.get("headers", []), (b"cache-control", b"no-store")],
                }
            await send(message)

        await self.app(scope, replay, send_no_store)


def create_app(generate: Generator = demo_generator) -> FastAPI:
    app = FastAPI(title="PII Guardrails Service", version="0.1.0")
    app.add_middleware(BodyLimit, limit=MAX_BODY_BYTES)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(_: Request, __: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "Invalid request body"}, status_code=422)

    @app.exception_handler(ProviderUnavailable)
    async def unavailable(_: Request, __: ProviderUnavailable) -> JSONResponse:
        return JSONResponse({"detail": "Generator unavailable"}, status_code=502)

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/redact")
    def redact_text(prompt: Prompt) -> RedactedResult:
        result = redact(prompt.text)
        return RedactedResult(text=result.text, detections=result.detections)

    @app.post("/v1/generate")
    def generate_safely(prompt: Prompt) -> AllowedResult | BlockedResult:
        return review(prompt.text, generate)

    return app


app = create_app()
