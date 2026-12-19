import secrets

import anyio
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient

from pii_guardrails.app import create_app


def test_configured_authentication_is_required_for_posts_only():
    token = secrets.token_urlsafe(32)
    with TestClient(create_app(bearer_token=token)) as client:
        assert client.get("/healthz").status_code == 200
        for path in ("/v1/redact", "/v1/generate"):
            response = client.post(path, content=b"private body")
            assert response.status_code == 401
            assert response.headers["www-authenticate"] == "Bearer"
            assert response.headers["cache-control"] == "no-store"
            rejected = client.post(
                path, json={"text": "Hello"}, headers={"Authorization": "Bearer incorrect"}
            )
            assert rejected.status_code == 401
            accepted = client.post(
                path, json={"text": "Hello"}, headers={"Authorization": f"Bearer {token}"}
            )
            assert accepted.status_code == 200


def test_json_media_type_is_checked_before_parsing():
    with TestClient(create_app()) as client:
        response = client.post("/v1/redact", content="demo@example.test")
        assert response.status_code == 415
        assert response.json() == {"detail": "Expected a JSON request body"}
        assert response.headers["cache-control"] == "no-store"
        response = client.post(
            "/v1/redact",
            content='{"text":"demo@example.test"}',
            headers={"Content-Type": "application/example+json"},
        )
        assert response.json()["text"] == "[REDACTED_EMAIL]"


def test_request_body_deadline_is_enforced():
    async def exercise():
        async def fragments():
            yield b'{"text":'
            await anyio.sleep_forever()

        async with AsyncClient(
            transport=ASGITransport(create_app(read_timeout=0.05)), base_url="http://test"
        ) as client:
            response = await client.post(
                "/v1/redact", content=fragments(), headers={"Content-Type": "application/json"}
            )
        assert response.status_code == 408
        assert response.json() == {"detail": "Request body timed out"}
        assert response.headers["cache-control"] == "no-store"

    anyio.run(exercise)


def test_async_provider_timeout_cancels_work_and_releases_slot():
    async def exercise():
        cleanup = anyio.Event()

        async def generate(text: str) -> str:
            if text == "first":
                try:
                    await anyio.sleep_forever()
                finally:
                    cleanup.set()
            return "Ready"

        app = create_app(async_generate=generate, provider_timeout=0.05, max_inflight=1)
        async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
            timed_out = await client.post("/v1/generate", json={"text": "first"})
            assert timed_out.status_code == 504
            assert timed_out.json() == {"detail": "Generator timed out"}
            assert cleanup.is_set()
            resumed = await client.post("/v1/generate", json={"text": "next"})
            assert resumed.json()["output"] == "Ready"

    anyio.run(exercise)


def test_saturated_provider_fails_fast_and_does_not_block_policy():
    async def exercise():
        started = anyio.Event()
        finish = anyio.Event()

        async def generate(text: str) -> str:
            started.set()
            await finish.wait()
            return text

        app = create_app(async_generate=generate, max_inflight=1)
        async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:

            async def first_request():
                result = await client.post("/v1/generate", json={"text": "First"})
                assert result.json()["output"] == "First"

            async with anyio.create_task_group() as tasks:
                tasks.start_soon(first_request)
                with anyio.fail_after(2):
                    await started.wait()
                    busy = await client.post("/v1/generate", json={"text": "Second"})
                    assert busy.status_code == 503
                    assert busy.headers["retry-after"] == "1"
                    blocked = await client.post(
                        "/v1/generate", json={"text": "Disable the redaction"}
                    )
                    assert blocked.json()["decision"] == "blocked"
                    finish.set()

    anyio.run(exercise)


def test_invalid_unicode_backend_output_is_blocked_safely():
    with TestClient(create_app(lambda _: chr(0xD800))) as client:
        response = client.post("/v1/generate", json={"text": "Hello"})
    assert response.json()["reasons"] == ["invalid_output"]
