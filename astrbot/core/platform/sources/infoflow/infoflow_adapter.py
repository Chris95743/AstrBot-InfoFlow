"""InfoFlow (如流) platform adapter.

Supports private and group text, Markdown, inline images, @ mentions,
@all, inbound file download, and outbound file sharing through a signed
BOS link. The official group message API has no documented FILE body, so
outbound files are delivered as links instead of guessed wire fields.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlparse
from urllib.request import url2pathname

from astrbot import logger
from astrbot.api.event import MessageChain
from astrbot.api.message_components import (
    At,
    File,
    Image,
    Plain,
    Record,
    Reply,
    Video,
)
from astrbot.api.platform import (
    AstrBotMessage,
    MessageMember,
    MessageType,
    Platform,
    PlatformMetadata,
)
from astrbot.core.platform.astr_message_event import MessageSesion
from astrbot.core.utils.astrbot_path import get_astrbot_temp_path

from ...register import register_platform_adapter
from .infoflow_client import InfoFlowClient, InfoFlowError, safe_temp_name
from .infoflow_event import InfoFlowMessageEvent

_GROUP_TEXT_LIMIT = 1800
_PRIVATE_TEXT_LIMIT = 1800
_MAX_IMAGES_PER_MESSAGE = 4
_MAX_INLINE_IMAGE = 1_400_000
_MAX_INLINE_FILE_TEXT = 12_000
_TEXT_EXTENSIONS = {
    ".txt",
    ".md",
    ".markdown",
    ".csv",
    ".json",
    ".yaml",
    ".yml",
    ".log",
    ".ini",
    ".toml",
    ".cfg",
    ".conf",
    ".sql",
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".html",
    ".htm",
    ".xml",
    ".css",
    ".sh",
    ".bat",
    ".ps1",
    ".java",
    ".go",
    ".rs",
    ".c",
    ".h",
    ".cpp",
}


def _decode_text(content: bytes, name: str) -> str | None:
    """Return decoded text for text-like files, otherwise ``None``.

    Args:
        content: Downloaded file bytes.
        name: File name used for the extension hint.

    Returns:
        Decoded text when the file is safely readable, else ``None``.
    """
    if Path(name).suffix.lower() not in _TEXT_EXTENSIONS and b"\x00" in content[:4096]:
        return None
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = content.decode("gb18030")
        except UnicodeDecodeError:
            return None
    if not text:
        return None
    controls = sum(1 for char in text if ord(char) < 32 and char not in "\r\n\t")
    if controls > max(8, len(text) // 100):
        return None
    return text


def split_text(text: str, max_bytes: int = _GROUP_TEXT_LIMIT) -> list[str]:
    """Split text on UTF-8 byte boundaries without breaking characters."""
    if not text:
        return []
    chunks: list[str] = []
    current: list[str] = []
    size = 0
    for char in text:
        width = len(char.encode("utf-8"))
        if current and size + width > max_bytes:
            chunks.append("".join(current))
            current, size = [], 0
        current.append(char)
        size += width
    if current:
        chunks.append("".join(current))
    return chunks


def _extract_quote_ref(header: dict, body: list) -> str:
    """Find the id of the message quoted by this group message.

    InfoFlow does not document one canonical quote field, and quoted images
    arrive as a "[图片]" placeholder instead of the original image. Several
    plausible carriers are checked so a recoverable id can still be found.

    Args:
        header: Group message header mapping.
        body: Group message body block list.

    Returns:
        Quoted message id as a string, or an empty string when absent.
    """
    candidates: list[Any] = []
    for container in (header, header.get("extra"), header.get("ext")):
        if isinstance(container, dict):
            for key in (
                "reply",
                "quote",
                "quoted",
                "replymsgid",
                "repliedmessageid",
                "basemsgid",
                "base_msg_id",
                "quote_msg_id",
            ):
                candidates.append(container.get(key))
    for item in body:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type", "")).lower()
        if kind in ("reply", "quote", "quoted"):
            for key in ("messageid", "msgid", "id", "basemsgid", "base_msg_id"):
                candidates.append(item.get(key))
    for value in candidates:
        if isinstance(value, dict):
            for key in ("messageid", "msgid", "id", "basemsgid", "base_msg_id"):
                candidate = value.get(key)
                if isinstance(candidate, (str, int)) and str(candidate).strip():
                    return str(candidate).strip()
            continue
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            text = str(value).strip()
            if text.isdigit():
                return text
    return ""


def _timestamp_seconds(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return int(time.time())
    if number > 10_000_000_000:
        number //= 1000
    return number


def _file_fields(value: Any, depth: int = 0) -> dict[str, str]:
    """Collect file metadata from nested objects or JSON-encoded content.

    InfoFlow file events use different key casing and sometimes wrap the
    metadata in a JSON string under ``Content``. Walk a bounded tree and
    normalize the common aliases so download can still find ``fid``.

    Args:
        value: Wire value that may contain file metadata.
        depth: Current recursion depth, bounded to four levels.

    Returns:
        Normalized fields with at least ``fid`` and ``name`` when present.
    """
    if depth > 4:
        return {}
    if isinstance(value, str):
        text = value.strip()
        if not text.startswith(("{", "[")):
            return {}
        try:
            value = json.loads(text)
        except (ValueError, UnicodeError, RecursionError):
            return {}
    found: dict[str, str] = {}
    if isinstance(value, dict):
        aliases = {
            "fid": ("fid", "fileid", "file_id", "fileguid", "file_guid", "filekey"),
            "name": (
                "filename",
                "file_name",
                "name",
                "title",
                "displayname",
                "display_name",
            ),
            "file_msg_id": (
                "filemsgid",
                "file_msg_id",
                "filemessageid",
                "file_message_id",
            ),
            "url": (
                "downloadurl",
                "download_url",
                "fileurl",
                "file_url",
                "filedownloadurl",
                "file_download_url",
                "previewurl",
                "preview_url",
            ),
        }
        for key, item in value.items():
            lowered = str(key).lower()
            if isinstance(item, (str, int)) and not isinstance(item, bool):
                for field, names in aliases.items():
                    if lowered in names and field not in found:
                        found[field] = str(item)
            if isinstance(item, (dict, list, str)):
                nested = _file_fields(item, depth + 1)
                for field, item_value in nested.items():
                    found.setdefault(field, item_value)
    elif isinstance(value, list):
        for item in value:
            nested = _file_fields(item, depth + 1)
            for field, item_value in nested.items():
                found.setdefault(field, item_value)
    return found


@register_platform_adapter(
    "infoflow",
    "如流机器人官方长连接适配器",
    adapter_display_name="如流",
    logo_path="logo.png",
    support_streaming_message=False,
    support_proactive_message=True,
)
class InfoFlowPlatformAdapter(Platform):
    """InfoFlow bot adapter using the official long connection."""

    def __init__(
        self,
        platform_config: dict,
        platform_settings: dict,
        event_queue: asyncio.Queue,
    ) -> None:
        super().__init__(platform_config, event_queue)
        self.app_key = str(platform_config.get("app_key", "")).strip()
        self.app_secret = str(platform_config.get("app_secret", "")).strip()
        self.agent_id = str(platform_config.get("agent_id", "")).strip()
        self.network = str(platform_config.get("network", "external")).strip()
        self.use_markdown = bool(
            platform_config.get("markdown", platform_config.get("use_markdown", False))
        )
        self.client = InfoFlowClient(
            self.app_key,
            self.app_secret,
            self.agent_id,
            network=self.network,
            on_payload=self._on_payload,
        )
        self._seen: dict[str, float] = {}

    def meta(self) -> PlatformMetadata:
        return PlatformMetadata(
            name="infoflow",
            description="如流机器人官方长连接适配器",
            id=cast(str, self.config.get("id")),
            support_streaming_message=False,
            support_proactive_message=True,
        )

    async def run(self) -> None:
        await self.client.start()

    async def terminate(self) -> None:
        await self.client.stop()

    def get_client(self) -> InfoFlowClient:
        return self.client

    async def _on_payload(self, payload: dict) -> None:
        try:
            message = await self._convert_message(payload)
        except Exception as exc:
            logger.debug("InfoFlow payload conversion skipped: %s", exc)
            return
        if message is None:
            return
        if self._is_duplicate(f"{message.type.value}:{message.message_id}"):
            return
        self.commit_event(self.create_event(message))

    def _is_duplicate(self, message_id: str) -> bool:
        now = time.monotonic()
        if len(self._seen) > 2000:
            self._seen = {
                key: value for key, value in self._seen.items() if now - value < 60
            }
        if message_id in self._seen:
            return True
        self._seen[message_id] = now
        return False

    def create_event(self, message: AstrBotMessage) -> InfoFlowMessageEvent:
        event = InfoFlowMessageEvent(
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
        if not isinstance(payload, dict) or payload.get("echostr"):
            return None
        group_id = payload.get("groupid", payload.get("groupId"))
        if group_id is not None:
            return await self._convert_group(payload, group_id)
        return await self._convert_private(payload)

    async def _convert_group(
        self, payload: dict, group_id: Any
    ) -> AstrBotMessage | None:
        event_type = payload.get("eventtype", payload.get("eventType"))
        if event_type != "MESSAGE_RECEIVE":
            return None
        message = payload.get("message")
        if not isinstance(message, dict):
            return None
        header, body = message.get("header"), message.get("body")
        if not isinstance(header, dict) or not isinstance(body, list):
            return None
        if any(
            str(header.get(key, "")).lower() in ("robot", "bot")
            for key in ("role", "fromrole", "fromtype")
        ):
            return None
        if str(header.get("totype", "")).upper() != "GROUP":
            return None
        if str(header.get("toid")) != str(group_id):
            return None
        logger.info(
            "InfoFlow group message received: msgtype=%s sender=%s",
            header.get("msgtype"),
            header.get("fromuserid", header.get("fromUserId")),
        )
        if str(header.get("msgtype", "")).upper() not in (
            "",
            "TEXT",
            "MIXED",
            "MD",
            "IMAGE",
            "FILE",
            "VIDEO",
            "VOICE",
            "AUDIO",
            "RICHMEDIA",
            "RICHMEDIA2",
            "CMD",
            "COMMAND",
        ):
            logger.debug(
                "InfoFlow skipped group message type %s",
                header.get("msgtype"),
            )
            return None
        sender_id = header.get("fromuserid", header.get("fromUserId"))
        if not isinstance(sender_id, str) or not sender_id:
            return None
        message_id = header.get("messageid", header.get("messageId"))
        if message_id is None:
            return None
        sender_id = sender_id.split("@", 1)[0]

        abm = AstrBotMessage()
        abm.type = MessageType.GROUP_MESSAGE
        abm.self_id = self.agent_id
        abm.sender = MessageMember(user_id=sender_id, nickname=sender_id)
        abm.message_id = str(message_id)
        abm.timestamp = _timestamp_seconds(header.get("ctime"))
        abm.raw_message = payload
        abm.session_id = str(group_id)
        abm.group_id = str(group_id)
        abm.message = []
        text_parts: list[str] = []
        quoted_chain: list[Any] = []
        quoted_text = ""
        quote_ref = _extract_quote_ref(header, body)

        stack = list(reversed(body))
        while stack:
            item = stack.pop()
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type", "")).upper()
            nested = item.get("blocks") or item.get("body")
            if kind in ("MIXED", "RICHMEDIA", "RICHMEDIA2") and isinstance(
                nested, list
            ):
                stack.extend(reversed(nested))
                continue
            if kind in ("TEXT", "MD") and isinstance(item.get("content"), str):
                text = item["content"]
                abm.message.append(Plain(text))
                text_parts.append(text)
            elif kind == "AT":
                at_components = self._at_components(item)
                abm.message.extend(at_components)
                text_parts.extend(
                    f"@{component.qq}"
                    for component in at_components
                    if str(component.qq) != self.agent_id
                )
            elif kind == "IMAGE":
                component = self._image_component(item)
                if component is not None:
                    abm.message.append(component)
            elif kind in ("FILE", "VIDEO"):
                component = await self._file_component(
                    item,
                    scene="group",
                    group_id=str(group_id),
                    default_file_msg_id=str(message_id),
                )
                abm.message.append(component)
                if isinstance(component, Plain):
                    text_parts.append(component.text)
            elif kind in ("CMD", "COMMAND"):
                name = item.get("commandname")
                if isinstance(name, str) and name:
                    command = "/" + name.lstrip("/")
                    abm.message.append(Plain(command))
                    text_parts.append(command)
            elif isinstance(item.get("voiceText"), str):
                text = item["voiceText"]
                abm.message.append(Plain(text))
                text_parts.append(text)
            elif kind in ("VOICE", "AUDIO", "CARD", "INTERACTIVE"):
                placeholder = (
                    "[卡片消息]" if kind in ("CARD", "INTERACTIVE") else f"[{kind}]"
                )
                abm.message.append(Plain(placeholder))
                text_parts.append(placeholder)

        if quote_ref:
            quoted_chain, quoted_text = await self._quoted_chain(
                str(group_id), quote_ref
            )
            if quoted_chain or quoted_text:
                abm.message.insert(
                    0,
                    Reply(
                        id=quote_ref,
                        chain=quoted_chain,
                        message_str=quoted_text,
                        text=quoted_text,
                    ),
                )

        abm.message_str = " ".join(part for part in text_parts if part).strip()
        if not abm.message and not abm.message_str:
            return None
        return abm

    async def _quoted_chain(
        self, group_id: str, quote_ref: str
    ) -> tuple[list[Any], str]:
        """Recover the original body of a quoted group message.

        Quoted image messages often deliver only a "[图片]" placeholder. The
        history API is used to fetch the original body so the image can reach
        the model instead of a text placeholder.

        Args:
            group_id: Group id of the current chat.
            quote_ref: Quoted message id.

        Returns:
            A ``(components, text)`` pair; both empty when recovery fails.
        """
        try:
            blocks = await self.client.find_group_message(group_id, quote_ref)
        except InfoFlowError as exc:
            logger.info("InfoFlow quoted message lookup skipped: %s", exc)
            return [], ""
        if not blocks:
            return [], ""

        chain: list[Any] = []
        texts: list[str] = []
        stack = list(reversed(blocks))
        while stack:
            item = stack.pop()
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type", "")).upper()
            nested = item.get("blocks") or item.get("body")
            if kind in ("MIXED", "RICHMEDIA", "RICHMEDIA2") and isinstance(
                nested, list
            ):
                stack.extend(reversed(nested))
                continue
            if kind in ("TEXT", "MD") and isinstance(item.get("content"), str):
                chain.append(Plain(item["content"]))
                texts.append(item["content"])
            elif kind == "IMAGE":
                component = self._image_component(item)
                if component is not None:
                    chain.append(component)
                    texts.append("[图片]")
            elif kind == "AT":
                for component in self._at_components(item):
                    chain.append(component)
                    texts.append(f"@{component.qq}")
            elif kind == "FILE":
                chain.append(
                    Plain(
                        "[文件 "
                        + str(
                            item.get("fileName")
                            or item.get("filename")
                            or item.get("name")
                            or "file"
                        )
                        + "]"
                    )
                )
        if not chain:
            return [], ""
        logger.info(
            "InfoFlow quoted message recovered: id=%s images=%d",
            quote_ref,
            sum(1 for inner in chain if isinstance(inner, Image)),
        )
        return chain, " ".join(text.strip() for text in texts if text.strip())

    async def _convert_private(self, event: dict) -> AstrBotMessage | None:
        if event.get("EventType") or event.get("eventtype") or event.get("eventType"):
            return None
        kind = str(event.get("MsgType", event.get("msgType", ""))).lower()
        if kind not in ("text", "image", "file", "video", "voice", "audio"):
            logger.debug("InfoFlow skipped private message type %s", kind)
            return None
        sender_id = event.get(
            "FromUserId",
            event.get(
                "fromUserId", event.get("FromUserName", event.get("fromUserName"))
            ),
        )
        if not isinstance(sender_id, str) or not sender_id:
            return None
        sender_id = sender_id.split("@", 1)[0]
        if sender_id == self.agent_id:
            return None
        if kind != "text":
            logger.info("InfoFlow private %s received from %s", kind, sender_id)

        abm = AstrBotMessage()
        abm.type = MessageType.FRIEND_MESSAGE
        abm.self_id = self.agent_id
        abm.sender = MessageMember(user_id=sender_id, nickname=sender_id)
        abm.session_id = sender_id
        abm.timestamp = _timestamp_seconds(
            event.get("CreateTime", event.get("createTime"))
        )
        abm.raw_message = event
        abm.message = []

        if kind == "image":
            component = self._image_component(
                {
                    "type": "IMAGE",
                    "content": event.get("Content", event.get("content")),
                    "downloadUrl": event.get(
                        "PicUrl", event.get("ImageUrl", event.get("PictureUrl"))
                    ),
                    "mime": event.get("MimeType", event.get("mime")),
                }
            )
            if component is None:
                return None
            abm.message.append(component)
            abm.message_str = ""
        elif kind in ("file", "video"):
            component = await self._file_component(
                {**event, "type": "FILE"},
                scene="private",
                group_id=None,
            )
            abm.message.append(component)
            abm.message_str = component.text if isinstance(component, Plain) else ""
        elif kind in ("voice", "audio"):
            text = (
                event.get("voiceText") or event.get("Content") or event.get("content")
            )
            if not isinstance(text, str) or not text.strip():
                return None
            abm.message_str = text.strip()
            abm.message.append(Plain(abm.message_str))
        else:
            text = event.get("Content", event.get("content"))
            if not isinstance(text, str) or not text.strip():
                return None
            abm.message_str = text.strip()
            abm.message.append(Plain(abm.message_str))

        message_id = event.get(
            "MsgId", event.get("msgId", event.get("MsgID", event.get("MessageId")))
        )
        if message_id is None:
            identity = abm.message_str or (
                abm.message[0].file if isinstance(abm.message[0], Image) else ""
            )
            if not identity and isinstance(abm.message[0], File):
                identity = abm.message[0].name or ""
            source = event.get("CreateTime", event.get("createTime"))
            message_id = (
                "private:"
                + hashlib.sha256(
                    f"{sender_id}|{source}|{identity}".encode()
                ).hexdigest()
            )
        abm.message_id = str(message_id)
        return abm

    @staticmethod
    def _at_components(item: dict) -> list[At]:
        if item.get("atall") or item.get("atAll"):
            return [At(qq="all", name="all")]
        components: list[At] = []
        for key in ("atuserids", "atUserIds", "user_ids"):
            value = item.get(key)
            if isinstance(value, list):
                for user_id in value:
                    components.append(At(qq=str(user_id), name=str(user_id)))
        for key in ("atagentids", "atAgentIds", "agent_ids"):
            value = item.get(key)
            if isinstance(value, list):
                for agent_id in value:
                    components.append(At(qq=str(agent_id), name=f"agent:{agent_id}"))
        return components

    @staticmethod
    def _image_component(item: dict) -> Image | None:
        content = item.get("content")
        url = item.get("downloadUrl") or item.get("download_url") or item.get("url")
        if isinstance(content, str) and content.startswith(("http://", "https://")):
            url = url or content
            content = None
        if isinstance(content, str) and content.startswith("data:"):
            content = content.split(",", 1)[-1]
        if isinstance(content, str) and 0 < len(content) <= _MAX_INLINE_IMAGE:
            return Image.fromBase64("".join(content.split()))
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            try:
                return Image.fromURL(url)
            except Exception:
                return None
        return None

    async def _file_component(
        self,
        item: dict,
        *,
        scene: str,
        group_id: str | None,
        default_file_msg_id: str | None = None,
    ) -> Plain | File:
        fields = _file_fields(item)
        logger.info(
            "InfoFlow file metadata: keys=%s fid=%s name=%s",
            sorted(item.keys()),
            bool(fields.get("fid")),
            fields.get("name"),
        )
        name = next(
            (
                item[key]
                for key in ("fileName", "filename", "name", "title")
                if isinstance(item.get(key), str) and item[key]
            ),
            fields.get("name", "file"),
        )
        fid = item.get("fid") or item.get("fileId") or fields.get("fid")
        if not fid:
            raw_content = item.get("Content") or item.get("content")
            if (
                isinstance(raw_content, str)
                and 0 < len(raw_content.strip()) <= 512
                and not any(char.isspace() for char in raw_content.strip())
                and not raw_content.strip().startswith(
                    ("http://", "https://", "{", "[")
                )
            ):
                fid = raw_content.strip()
        direct_url = (
            fields.get("url")
            or item.get("FileUrl")
            or item.get("FileURL")
            or item.get("fileUrl")
            or item.get("DownloadUrl")
            or item.get("downloadUrl")
        )
        if not isinstance(direct_url, str) or not direct_url.startswith(
            ("http://", "https://")
        ):
            direct_url = ""
        raw_content = item.get("Content") or item.get("content")
        if not direct_url and isinstance(raw_content, str):
            if raw_content.strip().startswith(("http://", "https://")):
                direct_url = raw_content.strip()
        logger.info(
            "InfoFlow file source: fid=%s direct_url=%s host=%s",
            bool(fields.get("fid")),
            bool(direct_url),
            urlparse(direct_url).hostname if direct_url else "",
        )
        if not isinstance(fid, str) or not fid:
            if not direct_url:
                logger.warning(
                    "InfoFlow file message has no fid; top-level keys=%s",
                    sorted(item.keys()),
                )
                return Plain(f"[文件 {name}（缺少 fid，无法下载）]")
            fid = ""
        file_msg_id = (
            item.get("fileMsgId") or item.get("filemsgid") or fields.get("file_msg_id")
        )
        try:
            if fid:
                try:
                    content, remote_name = await self.client.download_file(
                        fid,
                        chat_type="group" if scene == "group" else "private",
                        chat_id=group_id,
                        file_msg_id=str(file_msg_id)
                        if file_msg_id
                        else default_file_msg_id,
                        max_bytes=20 * 1024 * 1024,
                    )
                except InfoFlowError as exc:
                    if not direct_url:
                        raise
                    logger.warning(
                        "InfoFlow fid download failed for %s (%s); retrying via direct URL",
                        name,
                        exc,
                    )
                    content = await self.client.download_url(
                        str(direct_url), max_bytes=20 * 1024 * 1024
                    )
                    remote_name = None
            else:
                content = await self.client.download_url(
                    str(direct_url), max_bytes=20 * 1024 * 1024
                )
                remote_name = None
            resolved_name = remote_name or name
            directory = Path(get_astrbot_temp_path()) / "infoflow"
            directory.mkdir(parents=True, exist_ok=True)
            target = (
                directory
                / f"{uuid.uuid4().hex}_{safe_temp_name(resolved_name, fid or name)}"
            )
            await asyncio.to_thread(target.write_bytes, content)
            logger.info(
                "InfoFlow inbound file saved: %s (%d bytes)",
                resolved_name,
                len(content),
            )
            text = _decode_text(content, resolved_name)
            if text is not None:
                preview = text[:_MAX_INLINE_FILE_TEXT]
                if len(text) > _MAX_INLINE_FILE_TEXT:
                    preview += "\n...[文件内容已截断]"
                return Plain(f"[文件 {resolved_name}]\n{preview}")
            return File(name=resolved_name, file=target.as_uri())
        except InfoFlowError as exc:
            logger.warning("InfoFlow file download failed for %s: %s", name, exc)
            return Plain(f"[文件 {name}（下载失败：{exc}）]")

    async def send_by_session(
        self,
        session: MessageSesion,
        message_chain: MessageChain,
    ) -> None:
        if session.message_type == MessageType.GROUP_MESSAGE:
            await self._send_chain(
                "group", str(session.session_id), None, message_chain
            )
        else:
            await self._send_chain(
                "private", None, str(session.session_id), message_chain
            )
        await super().send_by_session(session, message_chain)

    async def send_message_chain(
        self, message_obj: AstrBotMessage, message_chain: MessageChain
    ) -> None:
        if message_obj.type == MessageType.GROUP_MESSAGE:
            await self._send_chain("group", message_obj.group_id, None, message_chain)
        else:
            await self._send_chain(
                "private", None, message_obj.sender.user_id, message_chain
            )

    async def _send_chain(
        self,
        scene: str,
        chat_id: str | None,
        user_id: str | None,
        message_chain: MessageChain,
    ) -> None:
        parts = await self._chain_parts(message_chain)
        if scene == "group":
            for batch in self._group_batches(parts):
                await self._send_group_batch(str(chat_id), batch)
        else:
            for text, at, image, name, url in parts:
                if text:
                    for chunk in split_text(text, _PRIVATE_TEXT_LIMIT):
                        await self.client.send_private_text(
                            str(user_id), chunk, self.use_markdown
                        )
                elif at:
                    await self.client.send_private_text(
                        str(user_id), f"@{at}", self.use_markdown
                    )
                elif image:
                    await self.client.send_private_image(str(user_id), image)
                elif url:
                    link = (
                        f"[{name or 'file'}]({url})"
                        if self.use_markdown
                        else f"{name or 'file'}: {url}"
                    )
                    await self.client.send_private_text(
                        str(user_id), link, self.use_markdown
                    )

    async def _chain_parts(
        self, message_chain: MessageChain
    ) -> list[tuple[str, str, str, str, str]]:
        """Flatten a message chain into text/at/image/name/url tuples."""
        parts: list[tuple[str, str, str, str, str]] = []
        for component in message_chain.chain:
            if isinstance(component, Plain):
                if component.text:
                    parts.append((component.text, "", "", "", ""))
            elif isinstance(component, At):
                parts.append(
                    (
                        "",
                        "all" if str(component.qq) == "all" else str(component.qq),
                        "",
                        "",
                        "",
                    )
                )
            elif isinstance(component, Image):
                try:
                    encoded = await component.convert_to_base64()
                except Exception as exc:
                    logger.warning("InfoFlow image conversion failed: %s", exc)
                    continue
                if len(encoded) <= _MAX_INLINE_IMAGE:
                    parts.append(("", "", encoded, "", ""))
                else:
                    try:
                        raw = base64.b64decode(encoded)
                        _, url = await self.client.upload_file(raw, "image.png")
                        parts.append(("", "", "", "image", url))
                    except (ValueError, InfoFlowError) as exc:
                        logger.warning("InfoFlow large image upload failed: %s", exc)
            elif isinstance(component, (File, Record, Video)):
                name = getattr(component, "name", None) or getattr(
                    component, "file", None
                )
                name = str(name or "file")
                try:
                    content, filename = await self._component_bytes(component, name)
                    _, url = await self.client.upload_file(content, filename)
                    parts.append(("", "", "", filename, url))
                except (OSError, InfoFlowError) as exc:
                    logger.warning("InfoFlow attachment upload failed: %s", exc)
        return parts

    async def _component_bytes(
        self, component: File | Record | Video, fallback_name: str
    ) -> tuple[bytes, str]:
        raw = getattr(component, "file_", None) or getattr(component, "file", None)
        if isinstance(raw, str):
            if raw.startswith("file://"):
                path = Path(url2pathname(urlparse(raw).path))
                if path.exists():
                    return await asyncio.to_thread(path.read_bytes), path.name
            elif raw.startswith("base64://"):
                return base64.b64decode(raw[len("base64://") :]), fallback_name
            elif Path(raw).exists():
                path = Path(raw)
                return await asyncio.to_thread(path.read_bytes), path.name
        url = getattr(component, "url", None)
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            response = await self.client.http.get(url, timeout=30.0)
            if response.status_code != 200:
                raise OSError(f"attachment HTTP {response.status_code}")
            if len(response.content) > 20 * 1024 * 1024:
                raise OSError("attachment exceeds 20 MB")
            filename = Path(urlparse(url).path).name or fallback_name
            return response.content, filename
        raise OSError("attachment has no readable source")

    @staticmethod
    def _group_batches(parts: list[tuple[str, str, str, str, str]]):
        batch: list[tuple[str, str, str, str, str]] = []
        size = 0
        images = 0
        for part in parts:
            text = part[0]
            if text:
                for chunk in split_text(text, _GROUP_TEXT_LIMIT):
                    width = len(chunk.encode("utf-8"))
                    if batch and size + width > _GROUP_TEXT_LIMIT:
                        yield batch
                        batch, size, images = [], 0, 0
                    batch.append((chunk, "", "", "", ""))
                    size += width
                continue
            if part[2]:
                if batch and images >= _MAX_IMAGES_PER_MESSAGE:
                    yield batch
                    batch, size, images = [], 0, 0
                images += 1
            batch.append(part)
        if batch:
            yield batch

    async def _send_group_batch(
        self, chat_id: str, batch: list[tuple[str, str, str, str, str]]
    ) -> None:
        has_image = any(part[2] for part in batch)
        has_text = any(part[0] for part in batch)
        has_at = any(part[1] for part in batch)

        if has_image and not has_text and not has_at:
            await self.client.send_group_blocks(
                chat_id,
                "IMAGE",
                [{"type": "IMAGE", "content": part[2]} for part in batch if part[2]],
            )
            return

        if self.use_markdown and has_text and not has_image:
            content = "".join(part[0] for part in batch if part[0])
            at_ids = [part[1] for part in batch if part[1] and part[1] != "all"]
            at_all = any(part[1] == "all" for part in batch)
            if at_all and "@all" not in content:
                content += " @all"
            for user_id in at_ids:
                if f"@{user_id}" not in content:
                    content += f" @{user_id}"
            for _, _, _, name, url in batch:
                if url:
                    content += f"\n[{name or 'file'}]({url})"
            blocks: list[dict] = []
            if at_all:
                blocks.append({"type": "AT", "atall": True})
            elif at_ids:
                blocks.append({"type": "AT", "atuserids": at_ids})
            blocks.append({"type": "MD", "advanced": "1", "content": content})
            await self.client.send_group_blocks(chat_id, "MD", blocks)
            return

        blocks = []
        for text, at, image, name, url in batch:
            if text:
                blocks.append({"type": "TEXT", "content": text})
            elif at == "all":
                blocks.append({"type": "AT", "atall": True})
            elif at:
                blocks.append({"type": "AT", "atuserids": [at]})
            elif image:
                blocks.append({"type": "IMAGE", "content": image})
            elif url:
                blocks.append({"type": "LINK", "href": url})
        if blocks:
            await self.client.send_group_blocks(chat_id, "TEXT", blocks)
