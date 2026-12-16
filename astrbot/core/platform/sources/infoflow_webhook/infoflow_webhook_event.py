"""InfoFlow custom-robot webhook message event."""

from __future__ import annotations

from typing import Any

from astrbot.api.event import AstrMessageEvent, MessageChain


class InfoFlowWebhookMessageEvent(AstrMessageEvent):
    """Event bound to one InfoFlow webhook adapter instance."""

    def __init__(
        self,
        message_str: str,
        message_obj: Any,
        platform_meta: Any,
        session_id: str,
        adapter: Any = None,
    ) -> None:
        super().__init__(message_str, message_obj, platform_meta, session_id)
        self.adapter = adapter

    async def send(self, message: MessageChain) -> None:
        if self.adapter is None:
            return
        await self.adapter.send_message_chain(self.message_obj, message)
        await super().send(message)

    async def send_streaming(self, generator, use_fallback: bool = False):
        buffer = None
        async for chain in generator:
            if buffer is None:
                buffer = chain
            else:
                buffer.chain.extend(chain.chain)
        if buffer is not None:
            buffer.squash_plain()
            await self.send(buffer)
        return await super().send_streaming(generator, use_fallback)
