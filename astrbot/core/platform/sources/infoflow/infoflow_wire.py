"""Protobuf frame codec and hardened WebSocket transport for InfoFlow.

The wire format mirrors the official InfoFlow SDK's ``proto/frame.proto``.
Only the fixed official gateways are ever contacted; the platform-issued
WebSocket URL is validated, DNS-pinned, and never followed across redirects.
"""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json
import logging
import re
import socket
import ssl
import zlib
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake

MAX_PAYLOAD = 8 * 1024 * 1024
MAX_FRAME = MAX_PAYLOAD + 256 * 1024
MAX_HEADERS = 64

GATEWAY = "infoflow-open-gateway.baidu.com"
INTERNAL_GATEWAY = "infoflow-open-gateway.weiyun.baidu.com"
INTERNAL_WS_PORT = 8869

ENDPOINTS = {
    "external": f"https://{GATEWAY}/open/ws/endpoint",
    "internal": f"https://{INTERNAL_GATEWAY}/open/ws/endpoint",
}
API_BASES = {
    "external": "https://api.im.baidu.com/api/v1",
    "internal": "http://apiin.im.baidu.com/api/v1",
}
BOS_BASE = "https://infoflow-open-gateway.baidu.com"

DATA = 1
CONTROL = 0


class WireError(ValueError):
    """Protocol or endpoint validation failure without secret material."""


class HandshakeAuthenticationError(WireError):
    """A definitive HTTP 401/403 from the approved WebSocket handshake."""


@dataclass
class Frame:
    """One InfoFlow protobuf frame."""

    seq_id: int = 0
    log_id: str = ""
    service: int = 0
    method: int = 0
    headers: list[tuple[str, str]] = field(default_factory=list)
    payload: bytes = b""


def _varint(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < 2**64:
        raise WireError("Invalid protobuf integer")
    output = bytearray()
    while value > 127:
        output.append((value & 127) | 128)
        value >>= 7
    output.append(value)
    return bytes(output)


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for index in range(10):
        if offset >= len(data):
            raise WireError("Truncated protobuf integer")
        byte = data[offset]
        offset += 1
        if index == 9 and byte > 1:
            raise WireError("Overflowing protobuf integer")
        value |= (byte & 127) << (index * 7)
        if byte < 128:
            if index and byte == 0:
                raise WireError("Noncanonical protobuf integer")
            return value, offset
    raise WireError("Invalid protobuf integer")


def _fields(data: bytes):
    offset = 0
    while offset < len(data):
        tag, offset = _read_varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if not 0 < number < 2**29:
            raise WireError("Invalid protobuf field")
        if wire == 0:
            value, offset = _read_varint(data, offset)
        elif wire == 2:
            length, offset = _read_varint(data, offset)
            if length > len(data) - offset:
                raise WireError("Truncated protobuf bytes")
            value = data[offset : offset + length]
            offset += length
        elif wire in (1, 5):
            length = 8 if wire == 1 else 4
            if length > len(data) - offset:
                raise WireError("Truncated protobuf fixed field")
            value = data[offset : offset + length]
            offset += length
        else:
            raise WireError("Unsupported protobuf wire type")
        yield number, wire, value


def _bytes_field(number: int, value: bytes) -> bytes:
    return _varint(number << 3 | 2) + _varint(len(value)) + value


def _string(value: bytes) -> str:
    if len(value) > 4096:
        raise WireError("Protobuf string too large")
    try:
        return value.decode("utf-8", errors="strict")
    except UnicodeError:
        raise WireError("Invalid protobuf UTF8") from None


def encode_frame(frame: Frame) -> bytes:
    """Encode a frame into protobuf wire bytes."""
    if (
        len(frame.payload) > MAX_PAYLOAD
        or len(frame.headers) > MAX_HEADERS
        or type(frame.service) is not int
        or not -(2**31) <= frame.service < 2**31
        or type(frame.method) is not int
        or not -(2**31) <= frame.method < 2**31
    ):
        raise WireError("Frame exceeds protocol bounds")
    output = bytearray(_varint(8) + _varint(frame.seq_id))
    log_id = frame.log_id.encode("utf-8")
    _string(log_id)
    output += _bytes_field(2, log_id)
    output += _varint(24) + _varint(frame.service % 2**64)
    output += _varint(32) + _varint(frame.method % 2**64)
    for key, value in frame.headers:
        key_bytes, value_bytes = key.encode("utf-8"), value.encode("utf-8")
        _string(key_bytes)
        _string(value_bytes)
        output += _bytes_field(
            5, _bytes_field(1, key_bytes) + _bytes_field(2, value_bytes)
        )
    output += _bytes_field(6, frame.payload)
    if len(output) > MAX_FRAME:
        raise WireError("Frame too large")
    return bytes(output)


def _gunzip(data: bytes, limit: int) -> bytes:
    try:
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        output = decoder.decompress(data, limit + 1)
        if (
            len(output) > limit
            or decoder.unconsumed_tail
            or not decoder.eof
            or decoder.unused_data
        ):
            raise WireError("Invalid or oversized gzip data")
        return output
    except zlib.error:
        raise WireError("Invalid gzip data") from None


def decode_frame(data: bytes) -> Frame:
    """Decode protobuf wire bytes into a frame."""
    if not isinstance(data, bytes) or len(data) > MAX_FRAME:
        raise WireError("Expected bounded binary frame")
    if data.startswith(b"\x1f\x8b"):
        data = _gunzip(data, MAX_FRAME)
    frame, seen = Frame(), set()
    for number, wire, value in _fields(data):
        if number not in (1, 2, 3, 4, 5, 6):
            continue
        if wire != (0 if number in (1, 3, 4) else 2):
            raise WireError("Wrong protobuf field type")
        if number != 5 and number in seen:
            raise WireError("Duplicate protobuf field")
        seen.add(number)
        if number in (1, 3, 4):
            if number != 1:
                if value >= 2**64 - 2**31:
                    value -= 2**64
                elif value >= 2**31:
                    raise WireError("Invalid protobuf int32")
            setattr(frame, {1: "seq_id", 3: "service", 4: "method"}[number], value)
        elif number == 2:
            frame.log_id = _string(value)
        elif number == 6:
            if len(value) > MAX_PAYLOAD:
                raise WireError("Payload too large")
            frame.payload = value
        else:
            if len(frame.headers) >= MAX_HEADERS:
                raise WireError("Too many headers")
            header, header_seen = {1: "", 2: ""}, set()
            for hn, hw, hv in _fields(value):
                if hn not in (1, 2):
                    continue
                if hw != 2 or hn in header_seen:
                    raise WireError("Invalid protobuf header")
                header_seen.add(hn)
                header[hn] = _string(hv)
            frame.headers.append((header[1], header[2]))
    return frame


def json_payload(frame: Frame) -> dict | None:
    """Decode a frame payload as JSON, unwrapping ``Encrypt`` when present."""
    data = frame.payload
    if not data:
        return None
    if data.startswith(b"\x1f\x8b") or ("encoding", "gzip") in frame.headers:
        data = _gunzip(data, MAX_PAYLOAD)
    try:
        payload = json.loads(data.decode("utf-8"))
        if isinstance(payload, dict) and isinstance(payload.get("Encrypt"), str):
            inner = json.loads(payload["Encrypt"])
            if not isinstance(inner, dict):
                raise ValueError
            payload = {**payload, **inner}
        return payload if isinstance(payload, dict) else None
    except (ValueError, UnicodeError, RecursionError):
        raise WireError("Invalid event JSON") from None


def make_frame(
    seq_id: int,
    method: int,
    kind: str,
    payload: dict,
    log_id: str = "",
) -> Frame:
    """Build a frame with a JSON payload and a ``type`` header."""
    return Frame(
        seq_id=seq_id,
        log_id=log_id or str(seq_id),
        method=method,
        headers=[("type", kind)],
        payload=json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(),
    )


def _parse_ws_url(url: str, *, official_host: bool = True):
    try:
        if (
            not isinstance(url, str)
            or len(url) > 8192
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url)
        ):
            raise ValueError
        parsed = urlsplit(url)
        connection_ids = parse_qs(parsed.query, strict_parsing=True).get(
            "connection_id", []
        )
        if (
            parsed.scheme not in ("ws", "wss")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or "#" in url
            or "\\" in url
            or len(connection_ids) != 1
            or not connection_ids[0]
            or len(connection_ids[0]) > 512
            or len(parsed.hostname) > 253
        ):
            raise ValueError
        try:
            ipaddress.ip_address(parsed.hostname)
        except ValueError:
            is_ip = False
        else:
            is_ip = True
        if (official_host and is_ip) or (
            not is_ip
            and (
                not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", parsed.netloc)
                or (official_host and not parsed.hostname.endswith(".baidu.com"))
                or any(
                    not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in parsed.hostname.split(".")
                )
            )
        ):
            raise ValueError
        if parsed.port is not None and not 0 < parsed.port <= 65535:
            raise ValueError
        return parsed, connection_ids[0]
    except (ValueError, TypeError):
        raise WireError("Unapproved WebSocket endpoint") from None


def validate_ws_url(url: str, network: str = "external") -> str:
    """Validate a platform-issued WebSocket URL and return its connection id."""
    parsed, connection_id = _parse_ws_url(url)
    if network == "external":
        approved = parsed.port in (None, 80 if parsed.scheme == "ws" else 443)
    elif network == "internal":
        approved = (
            parsed.hostname == INTERNAL_GATEWAY and parsed.port == INTERNAL_WS_PORT
        )
    else:
        approved = False
    if not approved:
        raise WireError("Unapproved WebSocket endpoint")
    return connection_id


def route_ws_url(url: str, network: str) -> str:
    """Apply the internal network authority while preserving scheme and query."""
    if network == "internal":
        _parse_ws_url(url, official_host=False)
        url = re.sub(
            r"^(wss?://)[^/?#]+",
            lambda match: match[1] + f"{INTERNAL_GATEWAY}:{INTERNAL_WS_PORT}",
            url,
            count=1,
        )
    validate_ws_url(url, network)
    return url


class _NoRedirectConnect(connect):
    def process_redirect(self, exc):
        response = getattr(exc, "response", None)
        status = getattr(response, "status_code", None)
        if status in (401, 403):
            raise HandshakeAuthenticationError(
                f"InfoFlow WebSocket HTTP {status}: authentication rejected"
            ) from None
        if type(status) is int and 100 <= status <= 599:
            raise WireError(
                f"InfoFlow WebSocket handshake HTTP {status}; redirects disabled"
            )
        raise WireError("Invalid InfoFlow WebSocket handshake response")


_WS_LOGGER = logging.Logger("astrbot.infoflow.ws")
_WS_LOGGER.addHandler(logging.NullHandler())
_WS_LOGGER.propagate = False


@asynccontextmanager
async def open_ws(url: str, network: str, x_source: str = "astrbot"):
    """Open a DNS-pinned WebSocket connection to an approved endpoint."""
    validate_ws_url(url, network)
    parsed = urlsplit(url)
    hostname = parsed.hostname
    port = parsed.port or (80 if parsed.scheme == "ws" else 443)
    loop = asyncio.get_running_loop()
    try:
        addresses = await asyncio.wait_for(
            loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM), 20
        )
    except TimeoutError:
        raise WireError("InfoFlow WebSocket DNS resolution timed out") from None
    except OSError:
        raise WireError("InfoFlow WebSocket DNS resolution failed") from None

    sock = None
    approved_address = False
    tcp_timeout = False
    try:
        for family, socktype, proto, _, address in addresses:
            ip = ipaddress.ip_address(address[0])
            if (
                ip.is_loopback
                or ip.is_unspecified
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or (network == "external" and not ip.is_global)
            ):
                continue
            approved_address = True
            candidate = socket.socket(family, socktype, proto)
            candidate.setblocking(False)
            try:
                await asyncio.wait_for(loop.sock_connect(candidate, address), 10)
            except asyncio.CancelledError:
                candidate.close()
                raise
            except TimeoutError:
                tcp_timeout = True
                candidate.close()
                continue
            except OSError:
                candidate.close()
                continue
            sock = candidate
            break
        if sock is None:
            if approved_address:
                reason = "timed out" if tcp_timeout else "failed"
                raise WireError(
                    f"InfoFlow WebSocket TCP connect {reason} (port {port})"
                )
            raise WireError("Gateway resolved to an unapproved address")

        options = {
            "sock": sock,
            "compression": None,
            "additional_headers": {"X-Source": x_source},
            "ping_interval": None,
            "open_timeout": 20,
            "close_timeout": 5,
            "max_size": MAX_FRAME,
            "max_queue": 16,
            "logger": _WS_LOGGER,
        }
        if parsed.scheme == "wss":
            options["server_hostname"] = hostname
        if "proxy" in inspect.signature(connect).parameters:
            options["proxy"] = None
        established = False
        try:
            async with _NoRedirectConnect(url, **options) as ws:
                established = True
                yield ws
        except (WireError, asyncio.CancelledError):
            raise
        except ssl.SSLCertVerificationError:
            raise WireError(
                "InfoFlow WebSocket TLS certificate verification failed"
            ) from None
        except ssl.SSLError:
            raise WireError("InfoFlow WebSocket TLS handshake failed") from None
        except InvalidHandshake:
            raise WireError("Invalid InfoFlow WebSocket handshake response") from None
        except ConnectionClosed:
            raise WireError("InfoFlow WebSocket connection closed") from None
        except TimeoutError:
            stage = "receive" if established else "handshake"
            raise WireError(f"InfoFlow WebSocket {stage} timed out") from None
        except OSError:
            stage = "receive" if established else "handshake"
            raise WireError(f"InfoFlow WebSocket {stage} network failure") from None
    finally:
        if sock is not None:
            sock.close()
