"""Run with the built image's Python, outside an editable development install.

Example: docker run --rm --network none --entrypoint python IMAGE \
    /app/tests/runtime_image_check.py
"""

import asyncio
import inspect
import json
import logging
from pathlib import Path
from typing import NoReturn

import httpx

from fastapi_proxy_lib.core.http import ForwardHttpProxy


def main() -> None:
    """Prove the imported distribution is the checkout packaged in this image."""
    root = Path("/app")
    loaded = Path(inspect.getfile(ForwardHttpProxy))
    source = root / "src/fastapi_proxy_lib/core/http.py"
    assert loaded.read_bytes() == source.read_bytes(), (
        "Runtime proxy distribution differs from the bundled checkout"
    )
    assert ("except httpx.TimeoutException as e:" in loaded.read_text()), (
        "Runtime proxy distribution is missing the timeout handler"
    )

    # Import the real deployment entrypoint, not only the library app factory.
    import sys

    sys.path.insert(0, str(root))
    import app as deployed

    records: list[logging.LogRecord] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    logger = logging.getLogger("fastapi_proxy_lib.core.http")
    handler = Capture()
    logger.addHandler(handler)
    logger.setLevel(logging.WARNING)

    async def run() -> None:
        for error_type in (
            httpx.ConnectTimeout,
            httpx.ReadTimeout,
            httpx.WriteTimeout,
            httpx.PoolTimeout,
        ):
            def fail(
                request: httpx.Request,
                current_error: type[httpx.TimeoutException] = error_type,
            ) -> NoReturn:
                raise current_error("synthetic-private-marker", request=request)

            async with httpx.AsyncClient(
                transport=httpx.MockTransport(fail)
            ) as upstream:
                deployed.app.state.unproxied_forward_proxy = ForwardHttpProxy(
                    upstream, proxy_filter=lambda _: None
                )
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=deployed.app),
                    base_url="http://proxy.test",
                ) as client:
                    response = await client.get(
                        "/https://erp.dovepaint.com.cn/read?ticket=synthetic-private-marker"
                    )
            assert response.status_code == 504
            assert response.json() == {
                "detail": {
                    "err_type": error_type.__name__,
                    "msg": "Upstream request timed out.",
                }
            }
            assert "synthetic-private-marker" not in response.text

    try:
        asyncio.run(run())
        assert len(records) == 4
        assert all(record.exc_info is None for record in records)
        assert all(record.stack_info is None for record in records)
        assert all("synthetic-private-marker" not in record.getMessage() for record in records)
        print(json.dumps({"runtime_checkout_parity": True, "entrypoint_timeout_cases": 4}))
    finally:
        logger.removeHandler(handler)


if __name__ == "__main__":
    main()
