"""Outbound HTTP client for InfoFlow custom group robots."""

from __future__ import annotations

import asyncio
import base64
import time
from collections import deque
from urllib.parse import urlparse

import httpx

_MAX_TEXT_CHARS = 1800
_MAX_MARKDOWN_CHARS = 2000
_MAX_LINK_CHARS = 1000
_MAX_IMAGE_BYTES = 1024 * 1024
_RATE_LIMIT = 20
_RATE_WINDOW = 60.0


class InfoFlowWebhookError(RuntimeError):
    """Sanitized webhook delivery failure."""


class _GroupWindow:
    def __init__(self) -> None:
        self.times: deque[float] = deque()
        self.lock = asyncio.Lock()


class InfoFlowWebhookClient:
    """Send messages through a custom robot's webhook URL."""

    def __init__(self, webhook_url: str) -> None:
        self.webhook_url = self._validate_url(webhook_url)
        self.http = httpx.AsyncClient(
            timeout=20.0,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
        )
        self._windows: dict[str, _GroupWindow] = {}

    @staticmethod
    def _validate_url(url: str) -> str:
        value = str(url or "").strip()
        parsed = urlparse(value)
        if (
            not value
            or len(value) > 4096
            or parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or any(char.isspace() for char in value)
        ):
            raise InfoFlowWebhookError("Invalid InfoFlow webhook URL")
        return value

    async def close(self) -> None:
        await self.http.aclose()

    async def _wait_slot(self, group_id: str) -> None:
        window = self._windows.setdefault(group_id, _GroupWindow())
        while True:
            async with window.lock:
                now = time.monotonic()
                while window.times and now - window.times[0] >= _RATE_WINDOW:
                    window.times.popleft()
                if len(window.times) < _RATE_LIMIT:
                    window.times.append(now)
                    return
                delay = _RATE_WINDOW - (now - window.times[0]) + 0.05
            await asyncio.sleep(max(0.05, delay))

    async def send_body(self, group_id: str, body: list[dict]) -> None:
        """Send one webhook message body to a group.

        Args:
            group_id: Numeric InfoFlow group id.
            body: Ordered webhook body blocks.

        Raises:
            InfoFlowWebhookError: The webhook rejected or did not accept the message.
        """
        if not body:
            raise InfoFlowWebhookError("Empty InfoFlow webhook body")
        try:
            target = int(group_id)
        except (TypeError, ValueError) as exc:
            raise InfoFlowWebhookError("Invalid InfoFlow group id") from exc
        await self._wait_slot(str(target))
        payload = {"message": {"header": {"toid": [target]}, "body": body}}
        try:
            response = await self.http.post(self.webhook_url, json=payload)
        except httpx.HTTPError:
            raise InfoFlowWebhookError("InfoFlow webhook network failure") from None
        if response.status_code != 200:
            raise InfoFlowWebhookError(f"InfoFlow webhook HTTP {response.status_code}")
        try:
            result = response.json()
        except ValueError:
            result = None
        if isinstance(result, dict):
            code = result.get("errorcode", result.get("errcode", result.get("code")))
            if code not in (None, 0, "0"):
                message = result.get("errmsg") or result.get("message") or code
                raise InfoFlowWebhookError(f"InfoFlow webhook rejected: {message}")

    async def send_text(
        self,
        group_id: str,
        text: str,
        *,
        markdown: bool = False,
        at_users: list[str] | None = None,
        at_all: bool = False,
        links: list[tuple[str, str]] | None = None,
    ) -> None:
        """Send text/Markdown with optional @ mentions and links.

        Args:
            group_id: Group id.
            text: Message text.
            markdown: Use Markdown when the message has no @ mention.
            at_users: User ids to mention.
            at_all: Mention everyone.
            links: ``(href, label)`` links delivered with text mode.
        """
        users = [str(item) for item in (at_users or []) if item][:50]
        link_items = [
            (href, label)
            for href, label in (links or [])
            if isinstance(href, str) and href.startswith(("http://", "https://"))
        ]
        if markdown and not users and not at_all and not link_items:
            for chunk in _split_chars(text, _MAX_MARKDOWN_CHARS):
                await self.send_body(group_id, [{"type": "MD", "content": chunk}])
            return

        at_blocks: list[dict] = []
        if at_all:
            at_blocks.append({"type": "AT", "atall": True})
        elif users:
            at_blocks.append({"type": "AT", "atuserids": users})
        link_blocks = [
            {"type": "LINK", "href": href[:_MAX_LINK_CHARS], "label": label}
            for href, label in link_items
        ]
        chunks = _split_chars(text, _MAX_TEXT_CHARS) or [""]
        for index, chunk in enumerate(chunks):
            body: list[dict] = []
            if chunk:
                body.append({"type": "TEXT", "content": chunk})
            if index == 0:
                body.extend(at_blocks)
            if index == len(chunks) - 1:
                body.extend(link_blocks)
            if body:
                await self.send_body(group_id, body)

    async def send_image(self, group_id: str, base64_data: str) -> None:
        """Send one inline image; the protocol allows only one per message."""
        try:
            raw = base64.b64decode(base64_data)
        except (ValueError, TypeError) as exc:
            raise InfoFlowWebhookError("Invalid image payload") from exc
        if not raw or len(raw) > _MAX_IMAGE_BYTES:
            raise InfoFlowWebhookError("InfoFlow image exceeds the 1 MB limit")
        await self.send_body(group_id, [{"type": "IMAGE", "content": base64_data}])


def _split_chars(text: str, limit: int) -> list[str]:
    if not text:
        return []
    return [text[index : index + limit] for index in range(0, len(text), limit)]
