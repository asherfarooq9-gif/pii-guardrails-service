import math
import os
from secrets import compare_digest

from anyio import fail_after
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from pii_guardrails.policy import MAX_BODY_BYTES, redact
from pii_guardrails.service import (
    AllowedResult,
    AsyncGenerator,
    BlockedResult,
    Generator,
    Prompt,
    Provider,
    ProviderBusy,
    ProviderTimeout,
    ProviderUnavailable,
    RedactedResult,
    demo_generator,
)


class RequestBoundary:
    """Authenticate and bound the bodies of the sensitive API routes."""

    def __init__(self, app: ASGIApp, read_timeout: float, token: str | None) -> None:
        self.app = app
        self.read_timeout = read_timeout
        self.token = token.encode("ascii") if token else None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return

        async def send_no_store(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {
                    **message,
                    "headers": [*message.get("headers", []), (b"cache-control", b"no-store")],
                }
            await send(message)

        headers = Headers(scope=scope)
        if not self.authorized(headers):
            response = JSONResponse(
                {"detail": "Authentication required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        else:
            content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if content_type == "application/json" or (
                content_type.startswith("application/") and content_type.endswith("+json")
            ):
                await self.read_body(scope, receive, send_no_store)
                return
            response = JSONResponse({"detail": "Expected a JSON request body"}, status_code=415)
        await response(scope, receive, send_no_store)

    def authorized(self, headers: Headers) -> bool:
        if self.token is None:
            return True
        scheme, _, credential = headers.get("authorization", "").partition(" ")
        return scheme.casefold() == "bearer" and compare_digest(
            credential.encode("latin-1"), self.token
        )

    async def read_body(self, scope: Scope, receive: Receive, send: Send) -> None:
        body = bytearray()
        oversized = False
        try:
            with fail_after(self.read_timeout):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > MAX_BODY_BYTES:
                        oversized = True
                        break
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            response = JSONResponse({"detail": "Request body timed out"}, status_code=408)
            await response(scope, receive, send)
            return
        if oversized:
            response = JSONResponse({"detail": "Request body too large"}, status_code=413)
            await response(scope, receive, send)
            return

        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            payload = bytes(body)
            body.clear()
            return {"type": "http.request", "body": payload, "more_body": False}

        await self.app(scope, replay, send)


def create_app(
    generate: Generator | None = None,
    *,
    async_generate: AsyncGenerator | None = None,
    bearer_token: str | None = None,
    max_inflight: int = 8,
    provider_timeout: float = 10.0,
    read_timeout: float = 10.0,
) -> FastAPI:
    if generate is not None and async_generate is not None:
        raise ValueError("Configure one generator")
    if not 1 <= max_inflight <= 32:
        raise ValueError("Set max_inflight between 1 and 32")
    if not all(math.isfinite(value) and value > 0 for value in (provider_timeout, read_timeout)):
        raise ValueError("Timeouts must be finite and positive")
    if bearer_token is not None and (
        len(bearer_token) < 32
        or not bearer_token.isascii()
        or not all(char.isprintable() and not char.isspace() for char in bearer_token)
    ):
        raise ValueError("Use a bearer token with at least 32 printable non-space ASCII characters")
    provider = Provider(
        generate if generate is not None else demo_generator,
        async_generate,
        max_inflight,
        provider_timeout,
    )

    app = FastAPI(title="PII Guardrails Service", version="0.1.0", redirect_slashes=False)
    app.add_middleware(RequestBoundary, read_timeout=read_timeout, token=bearer_token)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(_: Request, __: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "Invalid request body"}, status_code=422)

    @app.exception_handler(ProviderUnavailable)
    async def unavailable(_: Request, __: ProviderUnavailable) -> JSONResponse:
        return JSONResponse({"detail": "Generator unavailable"}, status_code=502)

    @app.exception_handler(ProviderTimeout)
    async def provider_deadline(_: Request, __: ProviderTimeout) -> JSONResponse:
        return JSONResponse({"detail": "Generator timed out"}, status_code=504)

    @app.exception_handler(ProviderBusy)
    async def provider_busy(_: Request, __: ProviderBusy) -> JSONResponse:
        return JSONResponse(
            {"detail": "Generator is busy"}, status_code=503, headers={"Retry-After": "1"}
        )

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/redact")
    def redact_text(prompt: Prompt) -> RedactedResult:
        result = redact(prompt.text)
        return RedactedResult(text=result.text, detections=result.detections)

    @app.post("/v1/generate")
    async def generate_safely(prompt: Prompt) -> AllowedResult | BlockedResult:
        return await provider.review(prompt.text)

    return app


app = create_app(bearer_token=os.getenv("PII_GUARDRAILS_BEARER_TOKEN"))
