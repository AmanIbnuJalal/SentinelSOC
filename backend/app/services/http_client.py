import asyncio
import logging
from typing import Any

import httpx

logger = logging.getLogger("sentinelsoc.http")

RETRYABLE_STATUS_CODES = {403, 429, 500, 502, 503, 504}


async def fetch_json_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    max_retries: int = 3,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """
    Fetch JSON from an external endpoint with timeout, retry, and backoff handling.
    Never logs sensitive headers such as apiKey.
    """
    last_exc: Exception | None = None

    for attempt in range(max_retries + 1):
        try:
            response = await client.get(
                url,
                params=params,
                headers=headers,
                timeout=timeout,
            )

            if response.status_code == 200:
                return response.json()

            if response.status_code in RETRYABLE_STATUS_CODES and attempt < max_retries:
                retry_after = response.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    delay = min(float(retry_after), 30.0)
                else:
                    delay = min(2.0 ** (attempt + 1), 20.0)
                logger.warning(
                    "HTTP %s from %s (attempt %s/%s). Retrying in %.1fs.",
                    response.status_code,
                    url,
                    attempt + 1,
                    max_retries + 1,
                    delay,
                )
                await asyncio.sleep(delay)
                continue

            response.raise_for_status()
        except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
            last_exc = exc
            if isinstance(exc, httpx.HTTPStatusError):
                status = exc.response.status_code
                if status not in RETRYABLE_STATUS_CODES or attempt >= max_retries:
                    raise
            if attempt >= max_retries:
                raise
            delay = min(2.0 ** (attempt + 1), 20.0)
            logger.warning(
                "Request error for %s (%s). Retrying in %.1fs.",
                url,
                type(exc).__name__,
                delay,
            )
            await asyncio.sleep(delay)

    if last_exc:
        raise last_exc
    raise RuntimeError(f"Failed to fetch JSON from {url}")
