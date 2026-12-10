"""Expected upstream failures must not escape or expose target credentials."""

import asyncio
import logging
from typing import NoReturn

import httpx
import pytest

from fastapi_proxy_lib.fastapi.app import forward_http_app


@pytest.mark.parametrize(
    "error_type",
    [httpx.ConnectTimeout, httpx.ReadTimeout, httpx.WriteTimeout, httpx.PoolTimeout],
)
def test_timeout_returns_504_without_traceback_or_private_url(
    error_type: type[httpx.TimeoutException], caplog: pytest.LogCaptureFixture
) -> None:
    """Exercise the actual ASGI route, with exception propagation enabled."""
    async def run():
        def fail(request: httpx.Request) -> NoReturn:
            raise error_type("private-ticket=synthetic-secret", request=request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(fail)) as upstream:
            app = forward_http_app(client=upstream, proxy_filter=lambda _: None)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://proxy.test"
            ) as client:
                return await client.get(
                    "/https://example.com/read?private-ticket=synthetic-secret"
                )

    with caplog.at_level(logging.WARNING, logger="fastapi_proxy_lib.core.http"):
        response = asyncio.run(run())
    assert response.status_code == 504
    assert response.json() == {
        "detail": {"err_type": error_type.__name__, "msg": "Upstream request timed out."}
    }
    records = [r for r in caplog.records if r.name == "fastapi_proxy_lib.core.http"]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING
    assert records[0].exc_info is None
    assert records[0].stack_info is None
    assert "synthetic-secret" not in response.text + caplog.text
    assert "example.com" not in response.text + caplog.text


@pytest.mark.parametrize("error_type", [RuntimeError, asyncio.CancelledError])
def test_unexpected_error_and_cancellation_are_not_swallowed(
    error_type: type[BaseException],
) -> None:
    """Only expected HTTPX timeouts are converted to a gateway response."""
    async def run():
        def fail(_request: httpx.Request) -> NoReturn:
            raise error_type("synthetic failure")

        async with httpx.AsyncClient(transport=httpx.MockTransport(fail)) as upstream:
            app = forward_http_app(client=upstream, proxy_filter=lambda _: None)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://proxy.test"
            ) as client:
                await client.get("/https://example.com/read")

    with pytest.raises(error_type):
        asyncio.run(run())


@pytest.mark.parametrize("status", [200, 500, 504])
def test_real_upstream_responses_are_not_reclassified(
    status: int, caplog: pytest.LogCaptureFixture
) -> None:
    """A real ERP error remains distinct from a proxy-generated timeout."""
    async def run():
        def respond(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status, stream=httpx.ByteStream(b"actual upstream body")
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as upstream:
            app = forward_http_app(client=upstream, proxy_filter=lambda _: None)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://proxy.test"
            ) as client:
                return await client.get("/https://example.com/read")

    with caplog.at_level(logging.WARNING, logger="fastapi_proxy_lib.core.http"):
        response = asyncio.run(run())
    assert response.status_code == status
    assert response.content == b"actual upstream body"
    assert not [r for r in caplog.records if r.name == "fastapi_proxy_lib.core.http"]
