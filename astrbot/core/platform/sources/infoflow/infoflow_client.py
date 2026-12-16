"""InfoFlow long-connection client and OpenAPI helpers.

This module implements the official bot WebSocket protocol directly (the SDK
is not a runtime dependency), plus message, file upload, and file download
calls that the adapter needs.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import random
import re
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx

from astrbot import logger

from .infoflow_wire import (
    API_BASES,
    BOS_BASE,
    CONTROL,
    DATA,
    ENDPOINTS,
    MAX_PAYLOAD,
    HandshakeAuthenticationError,
    WireError,
    decode_frame,
    encode_frame,
    json_payload,
    make_frame,
    open_ws,
    route_ws_url,
)

_BOS_MAX_BYTES = 20 * 1024 * 1024
_DEFAULT_DOWNLOAD_LIMIT = 20 * 1024 * 1024
_OBJECT_KEY = re.compile(r"^[A-Za-z0-9._/-]+$")
_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,8}$")
_USER = re.compile(r"^[A-Za-z0-9_.-]{1,256}$")


class InfoFlowError(RuntimeError):
    """Sanitized InfoFlow API or transport failure."""


def _debug_dump(kind: str, payload: dict) -> None:
    """Append one diagnostic record so download failures can be inspected."""
    try:
        from astrbot.core.utils.astrbot_path import get_astrbot_temp_path

        path = Path(get_astrbot_temp_path()) / "infoflow" / "file_debug.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "kind": kind,
            "payload": payload,
        }
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except Exception:  # noqa: BLE001 - diagnostics must never break messaging
        pass


class _RedactHttpLogs(logging.Filter):
    """Prevent httpx/httpcore from logging presigned URLs or credentials."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = "InfoFlow HTTP transport log redacted"
        record.args = ()
        record.exc_info = None
        record.exc_text = None
        return True


for _name in (
    "httpx",
    "httpcore",
    "httpcore.connection",
    "httpcore.http11",
    "httpcore.http2",
    "httpcore.proxy",
    "httpcore.socks",
):
    _logger = logging.getLogger(_name)
    if not any(isinstance(item, _RedactHttpLogs) for item in _logger.filters):
        _logger.addFilter(_RedactHttpLogs())


def _positive_id(value: object) -> bool:
    text = str(value)
    return (
        isinstance(value, (str, int))
        and not isinstance(value, bool)
        and len(text) <= 20
        and text.isascii()
        and text.isdigit()
        and 0 < int(text) < 2**64
    )


def _binary_id(value: str | int) -> int | str:
    return int(value) if isinstance(value, str) and value.isdigit() else value


class InfoFlowClient:
    """Async InfoFlow bot client with bounded retries and at-least-once ACK."""

    def __init__(
        self,
        app_key: str,
        app_secret: str,
        agent_id: str,
        *,
        network: str = "external",
        on_payload: Callable[[dict], Awaitable[None]] | None = None,
        x_source: str = "astrbot",
    ) -> None:
        self.app_key = app_key.strip()
        self.app_secret = app_secret.strip()
        self.agent_id = str(agent_id).strip()
        self.network = network if network in API_BASES else "external"
        self.on_payload = on_payload
        self.x_source = x_source

        self.http = httpx.AsyncClient(
            timeout=20.0,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
        )
        self._task: asyncio.Task | None = None
        self._ws = None
        self._sequence = 0
        self._token: tuple[str, str, float] | None = None
        self._token_lock = asyncio.Lock()
        self._send_lock = asyncio.Lock()
        self._next_send_at = 0.0
        self._pong_at = 0.0
        self._retry_count = -1
        self._retry_interval = 120.0
        self._retry_nonce = 30.0
        self._ping_interval = 120.0
        self._authentication_failed = False
        self._closed = False
        self.connected = False
        self.registration_ready = False

    async def start(self) -> None:
        """Connect and keep receiving until :meth:`stop` is called."""
        if self._task is not None and not self._task.done():
            return
        if not self.app_key or not self.app_secret or not _positive_id(self.agent_id):
            raise InfoFlowError("InfoFlow AppKey/AppSecret/AgentID is incomplete")
        self._closed = False
        await self._run()

    async def stop(self) -> None:
        """Close the WebSocket, cancel the run loop, and release HTTP resources."""
        self._closed = True
        task, self._task = self._task, None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self._ws = None
        self.connected = self.registration_ready = False
        await self.http.aclose()

    def _next_sequence(self) -> int:
        self._sequence = self._sequence % (2**53 - 1) + 1
        return self._sequence

    async def get_token(self) -> str:
        """Return a cached app access token, refreshing before expiry."""
        if self._authentication_failed:
            raise InfoFlowError("InfoFlow authentication previously failed")
        key = hashlib.sha256(
            json.dumps(
                [self.app_key, self.app_secret, self.network],
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        async with self._token_lock:
            if (
                self._token
                and self._token[0] == key
                and time.monotonic() < self._token[2]
            ):
                return self._token[1]
            base = API_BASES[self.network].replace("http://", "https://", 1)
            payload = {
                "app_key": self.app_key,
                "app_secret": hashlib.md5(self.app_secret.encode()).hexdigest(),
            }
            result = await self._request_json(
                "POST",
                base + "/auth/app_access_token",
                json_body=payload,
                operation="get token",
                headers={"X-OP-ACCESS-CHANNEL": self.x_source},
            )
            data = self._business(result, "get token")
            token, expire = data.get("app_access_token"), data.get("expire")
            if (
                not isinstance(token, str)
                or not token
                or len(token) > 8192
                or any(char.isspace() for char in token)
                or type(expire) is not int
                or expire <= 0
            ):
                raise InfoFlowError("Invalid InfoFlow token response")
            ttl = expire - 60 if expire > 60 else expire
            self._token = (key, token, time.monotonic() + ttl)
            return token

    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        json_body: dict | None = None,
        params: dict | None = None,
        headers: dict | None = None,
        data: dict | None = None,
        files: dict | None = None,
        operation: str,
    ) -> dict:
        try:
            response = await self.http.request(
                method,
                url,
                json=json_body,
                params=params,
                headers=headers,
                data=data,
                files=files,
            )
        except httpx.HTTPError:
            raise InfoFlowError(
                f"InfoFlow {operation} network failure, result unknown"
            ) from None
        if response.status_code != 200:
            if response.status_code in (401, 403):
                self._authentication_failed = True
                raise InfoFlowError(f"InfoFlow {operation} authentication rejected")
            raise InfoFlowError(f"InfoFlow {operation} HTTP {response.status_code}")
        if len(response.content) > MAX_PAYLOAD:
            raise InfoFlowError(f"InfoFlow {operation} response too large")
        try:
            result = response.json()
        except ValueError:
            raise InfoFlowError(f"InfoFlow {operation} returned invalid JSON") from None
        if not isinstance(result, dict):
            raise InfoFlowError(f"InfoFlow {operation} returned an invalid envelope")
        return result

    @staticmethod
    def _business(result: dict, operation: str, *, registration: bool = False) -> dict:
        if result.get("code") == "ok" or result.get("errcode") == 0:
            data = result.get("data")
            if registration and data is None:
                return {}
            if not isinstance(data, dict):
                raise InfoFlowError(f"InfoFlow {operation} missing response data")
            for layer in (data, data.get("data", {})):
                if not isinstance(layer, dict):
                    raise InfoFlowError(f"InfoFlow {operation} invalid response")
                for key in ("errcode", "errorcode"):
                    if key in layer and layer[key] != 0:
                        raise InfoFlowError(f"InfoFlow {operation} rejected")
                if layer.get("fail"):
                    raise InfoFlowError(f"InfoFlow {operation} had failed recipients")
                if "code" in layer:
                    code = layer["code"]
                    if code != "ok" and code not in (0, 200):
                        raise InfoFlowError(f"InfoFlow {operation} rejected")
            return data
        if registration and result.get("code") == 0:
            return {}
        raise InfoFlowError(f"InfoFlow {operation} was not confirmed")

    async def _endpoint(self) -> str:
        result = await self._request_json(
            "POST",
            ENDPOINTS[self.network],
            json_body={"app_key": self.app_key, "app_secret": self.app_secret},
            operation="allocate endpoint",
        )
        if type(result.get("code")) is not int or result.get("code") != 0:
            raise InfoFlowError("InfoFlow endpoint allocation failed")
        data = result.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("url"), str):
            raise InfoFlowError("Invalid InfoFlow endpoint response")
        self._apply_server_config(data.get("client_config"))
        return route_ws_url(data["url"], self.network)

    def _apply_server_config(self, value: object) -> None:
        if value is None:
            return
        if not isinstance(value, dict):
            raise InfoFlowError("Invalid InfoFlow client config")
        for name, attr, default, low, high in (
            ("reconnect_count", "_retry_count", -1, -1, 10000),
            ("reconnect_interval", "_retry_interval", 120, 1, 3600),
            ("reconnect_nonce", "_retry_nonce", 30, 0, 3600),
            ("ping_interval", "_ping_interval", 120, 1, 3600),
        ):
            number = value.get(name, default)
            if type(number) is not int or not low <= number <= high:
                raise InfoFlowError("InfoFlow client config out of range")
            setattr(self, attr, float(number) if isinstance(default, float) else number)

    async def _api_raw(self, path: str, body: dict, operation: str) -> dict:
        token = await self.get_token()
        return await self._request_json(
            "POST",
            API_BASES[self.network] + path,
            json_body=body,
            operation=operation,
            headers={
                "Authorization": "Bearer-" + token,
                "X-OP-ACCESS-CHANNEL": self.x_source,
                "LOGID": secrets.token_hex(8),
            },
        )

    async def _api(self, path: str, body: dict, operation: str) -> dict:
        result = await self._api_raw(path, body, operation)
        return self._business(result, operation)

    async def _register(self) -> None:
        await asyncio.sleep(1)
        result = await self._api_raw(
            "/imRobot/updateReCallUrl",
            {"enWebSocket": 1, "receiveMsgState": 1, "token": secrets.token_hex(16)},
            "register receiver",
        )
        code = result.get("code")
        errcode = result.get("errcode")
        data = result.get("data")
        data = data if isinstance(data, dict) else {}
        data_code = data.get("code")
        data_errcode = data.get("errcode")
        success = (
            code in ("ok", "success", "0", 0, "200", 200)
            or errcode in (0, "0")
            or data_code in ("ok", "0", "200", 0, 200)
            or data_errcode in (0, "0")
            or result.get("ok") is True
            or data.get("ok") is True
            or data.get("success") is True
        )
        if data_code not in (None, "ok", "0", "200", 0, 200) or data_errcode not in (
            None,
            0,
            "0",
        ):
            success = False
        if not success:
            logger.warning(
                "InfoFlow register response: code=%r errcode=%r data_keys=%s "
                "message=%r",
                code,
                errcode,
                sorted(data.keys()),
                data.get("message")
                or data.get("msg")
                or result.get("message")
                or result.get("msg"),
            )
            raise InfoFlowError("InfoFlow register receiver was not confirmed")
        self.registration_ready = True

    async def _heartbeat(self, ws) -> None:
        self._pong_at = 0.0
        pending_at = None
        while True:
            if pending_at is not None and self._pong_at < pending_at:
                raise InfoFlowError("InfoFlow heartbeat timed out")
            pending_at = time.monotonic()
            await ws.send(
                encode_frame(make_frame(self._next_sequence(), CONTROL, "ping", {}))
            )
            await asyncio.sleep(self._ping_interval)

    async def _handle_frame(self, ws, data: bytes | str) -> None:
        if isinstance(data, str):
            data = data.encode()
        frame = decode_frame(data)
        try:
            payload = json_payload(frame)
        except WireError:
            payload = None
        if frame.method == CONTROL:
            kind = next((value for key, value in frame.headers if key == "type"), None)
            if kind == "pong" or (
                isinstance(payload, dict) and payload.get("type") == "pong"
            ):
                self._pong_at = time.monotonic()
            return
        if frame.method != DATA:
            return
        if isinstance(payload, dict) and payload.get("echostr"):
            return
        if isinstance(payload, dict) and self.on_payload is not None:
            try:
                await self.on_payload(payload)
            except Exception as exc:
                logger.error("InfoFlow payload handler failed: %s", exc)
                raise InfoFlowError("InfoFlow payload handler failed") from None
        await ws.send(
            encode_frame(
                make_frame(
                    self._next_sequence(),
                    DATA,
                    "event_ack",
                    {"ackSeqId": frame.seq_id, "code": 0, "message": "ok"},
                    frame.log_id,
                )
            )
        )

    async def _receive(self, ws) -> None:
        async for data in ws:
            await self._handle_frame(ws, data)
        raise InfoFlowError("InfoFlow WebSocket closed")

    async def _session(self, url: str) -> None:
        async with open_ws(url, self.network, self.x_source) as ws:
            self._ws, self.connected = ws, True
            tasks = [
                asyncio.create_task(self._heartbeat(ws)),
                asyncio.create_task(self._receive(ws)),
                asyncio.create_task(self._register()),
            ]
            try:
                while tasks:
                    done, pending = await asyncio.wait(
                        tasks, return_when=asyncio.FIRST_COMPLETED
                    )
                    for task in done:
                        task.result()
                    tasks = list(pending)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

    async def _run(self) -> None:
        attempts = 0
        try:
            while not self._closed:
                try:
                    if self._authentication_failed:
                        raise InfoFlowError("InfoFlow authentication failed")
                    url = await self._endpoint()
                    await self._session(url)
                except asyncio.CancelledError:
                    raise
                except HandshakeAuthenticationError:
                    self._authentication_failed = True
                    logger.error(
                        "InfoFlow WebSocket authentication rejected; stop retrying"
                    )
                    return
                except Exception as exc:
                    was_ready = self.registration_ready
                    self.connected = self.registration_ready = False
                    self._ws = None
                    if self._authentication_failed:
                        logger.error("InfoFlow authentication failed; stop retrying")
                        return
                    if was_ready:
                        attempts = 0
                    if self._retry_count != -1 and attempts >= self._retry_count:
                        logger.error("InfoFlow retry limit reached: %s", exc)
                        return
                    attempts += 1
                    delay = self._retry_interval + random.random() * self._retry_nonce
                    logger.warning(
                        "InfoFlow connection lost; reconnecting in %.0fs: %s",
                        delay,
                        exc,
                    )
                    await asyncio.sleep(delay)
        finally:
            self.connected = self.registration_ready = False
            self._ws = None

    async def _reserve_send_slot(self) -> None:
        """Apply one account-wide 10 QPS budget to all outbound calls."""
        async with self._send_lock:
            delay = self._next_send_at - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            self._next_send_at = time.monotonic() + 0.11

    async def send_group_blocks(
        self, chat_id: str | int, msgtype: str, blocks: list[dict]
    ) -> dict:
        """Send one group message with an ordered body block list."""
        if not _positive_id(chat_id):
            raise InfoFlowError("Invalid InfoFlow group id")
        if not blocks:
            raise InfoFlowError("Empty InfoFlow message body")
        await self._reserve_send_slot()
        token = await self.get_token()
        client_msg_id = secrets.randbits(63) or 1
        body = {
            "message": {
                "header": {
                    "toid": int(chat_id),
                    "totype": "GROUP",
                    "msgtype": msgtype,
                    "clientmsgid": client_msg_id,
                    "role": "robot",
                },
                "body": blocks,
            }
        }
        result = await self._request_json(
            "POST",
            API_BASES[self.network] + "/robot/msg/groupmsgsend",
            json_body=body,
            operation="send group message",
            headers={
                "Authorization": "Bearer-" + token,
                "X-OP-ACCESS-CHANNEL": self.x_source,
                "LOGID": secrets.token_hex(8),
            },
        )
        return self._business(result, "send group message")

    async def send_private(self, user_id: str, msgtype: str, payload: dict) -> dict:
        """Send one private message to a user.

        Args:
            user_id: Target InfoFlow user id.
            msgtype: ``text``, ``md``, or ``image``.
            payload: Type-specific body mapping (``text``/``md``/``image``).
        """
        if not isinstance(user_id, str) or not _USER.fullmatch(
            user_id.split("@", 1)[0]
        ):
            raise InfoFlowError("Invalid InfoFlow user id")
        await self._reserve_send_slot()
        token = await self.get_token()
        body = {"touser": user_id.split("@", 1)[0], "msgtype": msgtype, **payload}
        result = await self._request_json(
            "POST",
            API_BASES[self.network] + "/app/message/send",
            json_body=body,
            operation="send private message",
            headers={
                "Authorization": "Bearer-" + token,
                "X-OP-ACCESS-CHANNEL": self.x_source,
                "LOGID": secrets.token_hex(8),
            },
        )
        return self._business(result, "send private message")

    async def send_private_text(self, user_id: str, text: str, markdown: bool) -> dict:
        """Send text or Markdown to a private chat."""
        if markdown:
            return await self.send_private(user_id, "md", {"md": {"content": text}})
        return await self.send_private(user_id, "text", {"text": {"content": text}})

    async def send_private_image(self, user_id: str, base64_data: str) -> dict:
        """Send an inline base64 image to a private chat."""
        return await self.send_private(
            user_id, "image", {"image": {"content": base64_data}}
        )

    async def upload_file(self, content: bytes, filename: str) -> tuple[str, str]:
        """Upload bytes to BOS and return ``(object_key, presigned_url)``."""
        if not isinstance(content, bytes) or not content:
            raise InfoFlowError("Empty upload content")
        if len(content) > _BOS_MAX_BYTES:
            raise InfoFlowError("Upload exceeds the 20 MB limit")
        safe_name = (filename or "file").replace("\\", "/").rsplit("/", 1)[-1]
        safe_name = safe_name.replace("\r", "").replace("\n", "").strip() or "file"
        extension = ""
        match = _EXTENSION.search(safe_name)
        if match is not None:
            extension = match.group(0).lower()
        object_key = f"astrbot/{time.strftime('%Y%m%d')}/{uuid.uuid4().hex}{extension}"
        if not _OBJECT_KEY.fullmatch(object_key):
            raise InfoFlowError("Generated object key is invalid")
        token = await self.get_token()
        headers = {
            "Authorization": "Bearer-" + token,
            "X-OP-ACCESS-CHANNEL": self.x_source,
            "LOGID": secrets.token_hex(8),
        }
        result = await self._request_json(
            "POST",
            BOS_BASE + "/im/bos/upload",
            data={"objectKey": object_key},
            files={"file": (safe_name, content, "application/octet-stream")},
            operation="upload file",
            headers=headers,
        )
        data = result.get("data")
        if result.get("code") != 200 or not isinstance(data, dict):
            raise InfoFlowError("InfoFlow file upload failed")
        uploaded_key = data.get("object_key")
        if not isinstance(uploaded_key, str) or not uploaded_key.strip():
            raise InfoFlowError("InfoFlow file upload returned no object key")
        url_result = await self._request_json(
            "GET",
            BOS_BASE + "/im/bos/getUrl",
            params={"objectKey": uploaded_key, "expirationSeconds": 3600},
            operation="sign file URL",
            headers=headers,
        )
        url_data = url_result.get("data")
        if url_result.get("code") != 200 or not isinstance(url_data, dict):
            raise InfoFlowError("InfoFlow file URL signing failed")
        url = url_data.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise InfoFlowError("InfoFlow file URL signing returned no URL")
        return uploaded_key, url

    async def get_download_url(
        self,
        fid: str,
        *,
        chat_type: str,
        chat_id: str | int | None = None,
        file_msg_id: str | None = None,
    ) -> dict:
        """Resolve a received chat file ``fid`` to a short-lived URL."""
        if not isinstance(fid, str) or not fid.strip():
            raise InfoFlowError("Invalid InfoFlow file id")
        if chat_type == "group":
            if chat_id is None or not file_msg_id:
                raise InfoFlowError(
                    "Group file download requires chat id and file message id"
                )
            path = "/open-file-service/file/get/download/url/byFid"
            body = {
                "fid": fid.strip(),
                "chatType": 2,
                "chatId": _binary_id(str(chat_id)),
                "fileMsgId": str(file_msg_id),
            }
        else:
            path = "/open-file-service/file/get/download/url/robot-chat/byFid"
            body = {"fid": fid.strip(), "chatType": 1}
        result = await self._api_raw(path, body, "resolve file download URL")
        top_code = result.get("code")
        if top_code not in (None, "ok"):
            _debug_dump(
                "download_url_rejected",
                {"path": path, "body": body, "response": result},
            )
            logger.warning(
                "InfoFlow file download URL rejected: path=%s code=%s message=%s raw=%s",
                path,
                top_code,
                result.get("message") or result.get("msg"),
                json.dumps(result, ensure_ascii=False)[:600],
            )
            raise InfoFlowError("InfoFlow file download URL was rejected")
        data = result.get("data") if isinstance(result.get("data"), dict) else result
        data_code = data.get("code")
        if data_code not in (None, 0, 200):
            _debug_dump(
                "download_url_rejected_inner",
                {"path": path, "body": body, "data": data},
            )
            logger.warning(
                "InfoFlow file download URL rejected (inner): path=%s code=%s message=%s raw=%s",
                path,
                data_code,
                data.get("message") or data.get("msg"),
                json.dumps(data, ensure_ascii=False)[:600],
            )
            raise InfoFlowError("InfoFlow file download URL was rejected")
        if isinstance(data.get("data"), dict):
            data = data["data"]
        if not isinstance(data, dict) or not isinstance(data.get("url"), str):
            raise InfoFlowError("InfoFlow file download URL is missing")
        return data

    async def find_group_message(
        self, group_id: str | int, message_id: str, *, window_seconds: int = 3600
    ) -> list[dict] | None:
        """Find one recent group message by id and return its body blocks.

        Quoted messages sometimes arrive as a preview only ("【图片】"), so the
        original message has to be fetched to recover the image payload.

        Args:
            group_id: Numeric group id.
            message_id: Quoted message id from the reply metadata.
            window_seconds: Lookback window, clamped to one day.

        Returns:
            The message body list when found, otherwise ``None``.

        Raises:
            InfoFlowError: The history request failed.
        """
        if not _positive_id(group_id) or not message_id:
            return None
        token = await self.get_token()
        end = int(time.time() * 1000)
        start = end - max(60, min(window_seconds, 86400)) * 1000
        result = await self._request_json(
            "GET",
            API_BASES[self.network] + "/im/message/list",
            params={
                "receiverId": int(str(group_id)),
                "startTime": start,
                "endTime": end,
                "pageSize": 50,
                "sortType": "desc",
            },
            operation="find quoted message",
            headers={
                "Authorization": "Bearer-" + token,
                "X-OP-ACCESS-CHANNEL": self.x_source,
                "LOGID": secrets.token_hex(8),
            },
        )
        if result.get("code") not in (None, "ok"):
            raise InfoFlowError("InfoFlow quoted message lookup was rejected")
        data = result.get("data") if isinstance(result.get("data"), dict) else {}
        if data.get("code") not in (None, 0, 200):
            raise InfoFlowError("InfoFlow quoted message lookup was rejected")
        page = data.get("data") if isinstance(data.get("data"), dict) else data
        items = next(
            (
                page[key]
                for key in ("items", "messages", "list", "records", "data")
                if isinstance(page.get(key), list)
            ),
            [],
        )
        for item in items:
            if not isinstance(item, dict):
                continue
            message = (
                item.get("message") if isinstance(item.get("message"), dict) else item
            )
            header = (
                message.get("header") if isinstance(message.get("header"), dict) else {}
            )
            candidate = (
                header.get("messageid")
                or message.get("messageid")
                or item.get("msgId")
                or item.get("messageId")
            )
            if str(candidate) != str(message_id):
                continue
            body = message.get("body")
            if body is None:
                body = message.get("content")
            if isinstance(body, list):
                return body
        return None

    async def download_file(
        self,
        fid: str,
        *,
        chat_type: str,
        chat_id: str | int | None = None,
        file_msg_id: str | None = None,
        max_bytes: int = _DEFAULT_DOWNLOAD_LIMIT,
    ) -> tuple[bytes, str | None]:
        """Download a received chat file as bytes with a hard size bound."""
        info = await self.get_download_url(
            fid, chat_type=chat_type, chat_id=chat_id, file_msg_id=file_msg_id
        )
        content = await self.download_url(info["url"], max_bytes=max_bytes)
        name = info.get("fileName")
        return content, name if isinstance(name, str) and name else None

    async def download_url(
        self, url: str, *, max_bytes: int = _DEFAULT_DOWNLOAD_LIMIT
    ) -> bytes:
        """Download a platform-issued URL with the current app token."""
        token = await self.get_token()
        try:
            async with self.http.stream(
                "GET",
                url,
                headers={"x-openapi-gateway-identity": "Bearer-" + token},
                timeout=30.0,
                follow_redirects=True,
            ) as response:
                if response.status_code != 200:
                    raise InfoFlowError(
                        f"InfoFlow file download HTTP {response.status_code}"
                    )
                content = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=65536):
                    content.extend(chunk)
                    if len(content) > max_bytes:
                        raise InfoFlowError("InfoFlow file exceeds download limit")
        except httpx.HTTPError:
            raise InfoFlowError("InfoFlow file download network failure") from None
        return bytes(content)


def safe_temp_name(name: str | None, fid: str) -> str:
    """Build a bounded, path-free temporary filename for a downloaded file."""
    candidate = Path((name or fid).replace("\\", "/")).name
    candidate = "".join(
        char for char in candidate if char not in ':*?"<>|\x00' and ord(char) >= 32
    ).strip()
    return candidate[:120] or "file"
