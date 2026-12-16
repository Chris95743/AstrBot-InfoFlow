"""InfoFlow custom group robot webhook adapter.

This adapter covers the "自定义机器人" protocol: the platform POSTs encrypted
group events to AstrBot's unified webhook endpoint and replies are sent through
the robot's webhook URL. It does not support private chats or files.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, cast
from urllib.parse import unquote

from astrbot import logger
from astrbot.api.event import MessageChain
from astrbot.api.message_components import At, File, Image, Plain, Record, Video
from astrbot.api.platform import (
    AstrBotMessage,
    MessageMember,
    MessageType,
    Platform,
    PlatformMetadata,
)
from astrbot.core.platform.astr_message_event import MessageSesion
from astrbot.core.utils.webhook_utils import log_webhook_info

from ...register import register_platform_adapter
from .infoflow_webhook_client import InfoFlowWebhookClient, InfoFlowWebhookError
from .infoflow_webhook_crypto import InfoFlowCallbackCrypto, InfoFlowCryptoError
from .infoflow_webhook_event import InfoFlowWebhookMessageEvent

_MAX_IMAGES = 4
_SEEN_LIMIT = 2000


@register_platform_adapter(
    "infoflow_webhook",
    "如流自定义群机器人 Webhook 适配器",
    adapter_display_name="如流自定义群机器人",
    logo_path="logo.png",
    support_streaming_message=False,
    support_proactive_message=True,
)
class InfoFlowWebhookPlatformAdapter(Platform):
    """InfoFlow custom robot adapter using a unified HTTP callback."""

    def __init__(
        self,
        platform_config: dict,
        platform_settings: dict,
        event_queue: asyncio.Queue,
    ) -> None:
        super().__init__(platform_config, event_queue)
        self.webhook_url = str(platform_config.get("webhook_url", "")).strip()
        self.callback_token = str(
            platform_config.get("callback_token", platform_config.get("token", ""))
        ).strip()
        self.encoding_aes_key = str(
            platform_config.get("encoding_aes_key", platform_config.get("aes_key", ""))
        ).strip()
        self.use_markdown = bool(
            platform_config.get("markdown", platform_config.get("use_markdown", False))
        )
        self.webhook_uuid = str(platform_config.get("webhook_uuid", "")).strip()
        self.crypto = (
            InfoFlowCallbackCrypto(self.callback_token, self.encoding_aes_key)
            if self.callback_token and self.encoding_aes_key
            else None
        )
        self.client = (
            InfoFlowWebhookClient(self.webhook_url) if self.webhook_url else None
        )
        self._stop_event: asyncio.Event | None = None
        self._seen: dict[str, float] = {}

    def meta(self) -> PlatformMetadata:
        return PlatformMetadata(
            name="infoflow_webhook",
            description="如流自定义群机器人 Webhook 适配器",
            id=cast(str, self.config.get("id")),
            support_streaming_message=False,
            support_proactive_message=True,
        )

    async def run(self) -> None:
        if self.client is None:
            raise RuntimeError("InfoFlow custom robot webhook_url is required")
        if self.crypto is None:
            raise RuntimeError(
                "InfoFlow custom robot callback_token and encoding_aes_key are required"
            )
        if not self.unified_webhook():
            raise RuntimeError(
                "InfoFlow custom robot requires unified webhook mode with a webhook UUID"
            )
        if self.config.get("unified_webhook_mode") and self.webhook_uuid:
            log_webhook_info(
                self.meta().adapter_display_name or self.meta().name,
                self.webhook_uuid,
            )
        self._stop_event = asyncio.Event()
        await self._stop_event.wait()

    async def terminate(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self.client is not None:
            await self.client.close()

    def get_client(self) -> InfoFlowWebhookClient | None:
        return self.client

    async def webhook_callback(self, request: Any) -> Any:
        """Handle InfoFlow callback URL verification and encrypted messages.

        Args:
            request: AstrBot webhook request wrapper.

        Returns:
            Plain response required by the InfoFlow callback protocol.
        """
        if self.crypto is None:
            logger.error("InfoFlow webhook callback crypto is not configured")
            return "callback crypto is not configured", 500
        method = str(getattr(request, "method", "POST")).upper()
        args = getattr(request, "args", {})
        signature = args.get("signature") or args.get("msg_signature") or ""
        timestamp = args.get("timestamp") or ""
        nonce = args.get("rn") or args.get("nonce") or ""
        try:
            if method == "GET":
                echo = args.get("echostr") or ""
                if not echo:
                    return "ok"
                self.crypto.verify(signature, timestamp, nonce, echo)
                return self.crypto.decrypt(echo)

            raw = (await request.get_data()).decode("utf-8", errors="strict")
            if "echostr=" in raw:
                form = {
                    key: unquote(value)
                    for key, _, value in (
                        pair.partition("=") for pair in raw.split("&")
                    )
                }
                echo = form.get("echostr", "")
                form_signature = (
                    form.get("signature") or form.get("msg_signature") or signature
                )
                form_timestamp = form.get("timestamp") or timestamp
                form_nonce = form.get("rn") or form.get("nonce") or nonce
                self.crypto.verify(form_signature, form_timestamp, form_nonce, echo)
                return self.crypto.decrypt(echo)
            ciphertext = raw
            try:
                candidate = json.loads(raw)
            except ValueError:
                candidate = None
            if isinstance(candidate, dict) and isinstance(
                candidate.get("encrypt"), str
            ):
                ciphertext = candidate["encrypt"]
            self.crypto.verify(signature, timestamp, nonce, ciphertext)
            plaintext = self.crypto.decrypt(ciphertext)
            payload = json.loads(plaintext)
            if not isinstance(payload, dict):
                raise InfoFlowCryptoError("callback payload is not an object")
            message = await self._convert_message(payload)
            if message is not None and not self._is_duplicate(message.message_id):
                self.commit_event(self.create_event(message))
            return "success"
        except InfoFlowCryptoError as exc:
            logger.warning("InfoFlow webhook callback rejected: %s", exc)
            return "forbidden", 403
        except (UnicodeDecodeError, ValueError) as exc:
            logger.warning("InfoFlow webhook payload is invalid: %s", exc)
            return "bad request", 400

    def _is_duplicate(self, message_id: str) -> bool:
        now = time.monotonic()
        if len(self._seen) > _SEEN_LIMIT:
            self._seen = {
                key: value for key, value in self._seen.items() if now - value < 60
            }
        if message_id in self._seen:
            return True
        self._seen[message_id] = now
        return False

    def create_event(self, message: AstrBotMessage) -> InfoFlowWebhookMessageEvent:
        event = InfoFlowWebhookMessageEvent(
            message_str=message.message_str,
            message_obj=message,
            platform_meta=self.meta(),
            session_id=message.session_id,
            adapter=self,
        )
        event.is_at_or_wake_command = True
        event.is_wake = True
        return event

    async def _convert_message(self, payload: dict) -> AstrBotMessage | None:
        if payload.get("eventtype") != "MESSAGE_RECEIVE":
            return None
        group_id = payload.get("groupid")
        message = payload.get("message")
        if group_id is None or not isinstance(message, dict):
            return None
        header, body = message.get("header"), message.get("body")
        if not isinstance(header, dict) or not isinstance(body, list):
            return None
        if str(header.get("totype", "")).upper() != "GROUP":
            return None
        sender_id = header.get("fromuserid")
        message_id = header.get("messageid")
        if not isinstance(sender_id, str) or not sender_id or message_id is None:
            return None
        if str(header.get("toid")) != str(group_id):
            return None

        abm = AstrBotMessage()
        abm.type = MessageType.GROUP_MESSAGE
        abm.self_id = str(payload.get("agentid") or "infoflow_webhook")
        abm.sender = MessageMember(user_id=sender_id, nickname=sender_id)
        abm.message_id = str(message_id)
        abm.timestamp = _timestamp_seconds(
            header.get("servertime") or payload.get("time")
        )
        abm.raw_message = payload
        abm.session_id = str(group_id)
        abm.group_id = str(group_id)
        abm.message = []
        text_parts: list[str] = []
        images = 0

        for item in body:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type", "")).lower()
            if kind == "text":
                text = item.get("content")
                if isinstance(text, str):
                    abm.message.append(Plain(text))
                    text_parts.append(text)
            elif kind == "command":
                name = item.get("commandname")
                if isinstance(name, str) and name:
                    command = "/" + name.lstrip("/")
                    abm.message.append(Plain(command))
                    text_parts.append(command)
            elif kind == "at":
                target = item.get("robotid") or item.get("userid")
                name = item.get("name")
                if target is not None:
                    abm.message.append(At(qq=str(target), name=str(name or "")))
                    text_parts.append(f"@{name or target}")
            elif kind == "link":
                label = item.get("label") or item.get("href")
                if isinstance(label, str) and label:
                    abm.message.append(Plain(label))
                    text_parts.append(label)
            elif kind == "image" and images < _MAX_IMAGES:
                url = item.get("downloadurl") or item.get("downloadUrl")
                if isinstance(url, str) and url.startswith(("http://", "https://")):
                    try:
                        abm.message.append(Image.fromURL(url))
                        images += 1
                    except Exception:
                        logger.debug("InfoFlow webhook image URL was rejected")

        abm.message_str = " ".join(part.strip() for part in text_parts if part.strip())
        if not abm.message and not abm.message_str:
            return None
        return abm

    async def send_by_session(
        self,
        session: MessageSesion,
        message_chain: MessageChain,
    ) -> None:
        if session.message_type != MessageType.GROUP_MESSAGE:
            logger.warning("InfoFlow custom robot only supports group messages")
            return
        await self._send_chain(str(session.session_id), message_chain)
        await super().send_by_session(session, message_chain)

    async def send_message_chain(
        self, message_obj: AstrBotMessage, message_chain: MessageChain
    ) -> None:
        if message_obj.type != MessageType.GROUP_MESSAGE:
            logger.warning("InfoFlow custom robot only supports group messages")
            return
        await self._send_chain(message_obj.group_id, message_chain)

    async def _send_chain(self, group_id: str, message_chain: MessageChain) -> None:
        if self.client is None:
            raise RuntimeError("InfoFlow custom robot webhook_url is required")
        texts: list[str] = []
        at_users: list[str] = []
        at_all = False
        images: list[str] = []
        links: list[tuple[str, str]] = []

        for component in message_chain.chain:
            if isinstance(component, Plain):
                if component.text:
                    texts.append(component.text)
            elif isinstance(component, At):
                if str(component.qq) == "all":
                    at_all = True
                else:
                    at_users.append(str(component.qq))
            elif isinstance(component, Image):
                try:
                    images.append(await component.convert_to_base64())
                except Exception as exc:
                    logger.warning("InfoFlow webhook image conversion failed: %s", exc)
            elif isinstance(component, File):
                name = component.name or "file"
                url = component.url
                if isinstance(url, str) and url.startswith(("http://", "https://")):
                    links.append((url, str(name)))
                else:
                    texts.append(f"[文件 {name}]")
            elif isinstance(component, (Record, Video)):
                texts.append("[暂不支持的消息类型]")

        text = "".join(texts).strip()
        if text or at_users or at_all or links:
            await self.client.send_text(
                group_id,
                text,
                markdown=self.use_markdown,
                at_users=at_users,
                at_all=at_all,
                links=links,
            )
        for image in images:
            try:
                await self.client.send_image(group_id, image)
            except InfoFlowWebhookError as exc:
                logger.warning("InfoFlow webhook image delivery failed: %s", exc)


def _timestamp_seconds(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return int(time.time())
    if number > 10_000_000_000:
        number //= 1000
    return number
