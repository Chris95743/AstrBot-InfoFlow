import asyncio
import base64
import json

import httpx
import pytest

from astrbot.api.message_components import At, Image, Plain
from astrbot.core.message.message_event_result import MessageChain
from astrbot.core.platform.sources.infoflow_webhook import (
    infoflow_webhook_adapter as adapter_module,
)
from astrbot.core.platform.sources.infoflow_webhook.infoflow_webhook_adapter import (
    InfoFlowWebhookPlatformAdapter,
)
from astrbot.core.platform.sources.infoflow_webhook.infoflow_webhook_client import (
    InfoFlowWebhookClient,
    InfoFlowWebhookError,
)
from astrbot.core.platform.sources.infoflow_webhook.infoflow_webhook_crypto import (
    InfoFlowCallbackCrypto,
    InfoFlowCryptoError,
)

KEY = base64.b64encode(b"k" * 32).decode().rstrip("=")
CONFIG = {
    "id": "infoflow_webhook-test",
    "type": "infoflow_webhook",
    "webhook_url": "https://example.com/webhook?access_token=test",
    "callback_token": "token",
    "encoding_aes_key": KEY,
    "unified_webhook_mode": True,
    "webhook_uuid": "0123456789abcdef",
    "markdown": False,
}


class FakeRequest:
    def __init__(self, method: str, args: dict, body: bytes = b"") -> None:
        self.method = method
        self.args = args
        self._body = body

    async def get_data(self) -> bytes:
        return self._body


def _adapter() -> InfoFlowWebhookPlatformAdapter:
    return InfoFlowWebhookPlatformAdapter(CONFIG, {}, asyncio.Queue())


def _payload() -> dict:
    return {
        "eventtype": "MESSAGE_RECEIVE",
        "agentid": 123,
        "groupid": 123456,
        "message": {
            "header": {
                "fromuserid": "zhangsan",
                "toid": 123456,
                "totype": "GROUP",
                "msgtype": "MIXED",
                "messageid": 123456789,
                "servertime": 1_700_000_000_000,
            },
            "body": [
                {"type": "command", "commandname": "Test"},
                {"type": "TEXT", "content": " hello"},
                {"type": "AT", "userid": "lisi", "name": "李四"},
                {"type": "TEXT", "content": " hi"},
                {"type": "LINK", "label": "https://example.com"},
                {
                    "type": "IMAGE",
                    "downloadurl": "https://example.com/image.png",
                },
            ],
        },
        "time": 1_700_000_000_000,
    }


def test_crypto_round_trip_and_signature():
    crypto = InfoFlowCallbackCrypto("token", KEY)
    encrypted = crypto.encrypt('{"hello":"世界"}')
    assert crypto.decrypt(encrypted) == '{"hello":"世界"}'
    signature = crypto.signature("1700000000", "nonce", encrypted)
    crypto.verify(signature, "1700000000", "nonce", encrypted)
    with pytest.raises(InfoFlowCryptoError):
        crypto.verify("bad", "1700000000", "nonce", encrypted)


def test_crypto_rejects_invalid_key():
    with pytest.raises(InfoFlowCryptoError):
        InfoFlowCallbackCrypto("token", "short")


@pytest.mark.asyncio
async def test_url_verification_returns_decrypted_echo():
    adapter = _adapter()
    crypto = adapter.crypto
    echo = crypto.encrypt("echo-123")
    request = FakeRequest(
        "GET",
        {
            "signature": crypto.signature("1700000000", "nonce", echo),
            "timestamp": "1700000000",
            "rn": "nonce",
            "echostr": echo,
        },
    )
    assert await adapter.webhook_callback(request) == "echo-123"
    await adapter.client.close()


@pytest.mark.asyncio
async def test_post_form_url_verification():
    adapter = _adapter()
    crypto = adapter.crypto
    echo = crypto.encrypt("echo-post")
    body = (
        "signature="
        + crypto.signature("1700000000", "nonce", echo)
        + "&timestamp=1700000000&rn=nonce&echostr="
        + echo
    ).encode()
    assert await adapter.webhook_callback(FakeRequest("POST", {}, body)) == "echo-post"
    await adapter.client.close()


@pytest.mark.asyncio
async def test_encrypted_message_is_committed():
    adapter = _adapter()
    crypto = adapter.crypto
    plaintext = json.dumps(_payload(), ensure_ascii=False)
    ciphertext = crypto.encrypt(plaintext)
    request = FakeRequest(
        "POST",
        {
            "signature": crypto.signature("1700000000", "nonce", ciphertext),
            "timestamp": "1700000000",
            "rn": "nonce",
        },
        ciphertext.encode(),
    )
    assert await adapter.webhook_callback(request) == "success"
    event = adapter._event_queue.get_nowait()
    assert event.message_obj.group_id == "123456"
    assert event.message_obj.sender.user_id == "zhangsan"
    assert event.message_str.startswith("/Test")
    assert any(isinstance(item, At) for item in event.message_obj.message)
    await adapter.client.close()


@pytest.mark.asyncio
async def test_bad_signature_is_rejected():
    adapter = _adapter()
    request = FakeRequest(
        "POST",
        {"signature": "bad", "timestamp": "1", "rn": "n"},
        b"ciphertext",
    )
    result = await adapter.webhook_callback(request)
    assert result == ("forbidden", 403)
    await adapter.client.close()


@pytest.mark.asyncio
async def test_inbound_conversion_renders_text_at_link_image(monkeypatch):
    adapter = _adapter()
    monkeypatch.setattr(
        adapter_module.Image,
        "fromURL",
        staticmethod(lambda url: Image(file=url)),
    )
    message = await adapter._convert_message(_payload())
    assert message is not None
    assert message.message_str == "/Test hello @李四 hi https://example.com"
    assert any(isinstance(item, Image) for item in message.message)
    assert message.timestamp == 1_700_000_000
    await adapter.client.close()


@pytest.mark.asyncio
async def test_outbound_text_with_at_and_link():
    adapter = _adapter()
    calls = []

    async def fake_send(group_id, text, **kwargs):
        calls.append((group_id, text, kwargs))

    adapter.client.send_text = fake_send
    await adapter._send_chain(
        "123456",
        MessageChain(
            chain=[
                Plain("hello"),
                At(qq="lisi"),
                Plain(" world"),
            ]
        ),
    )
    assert calls[0][0] == "123456"
    assert calls[0][1] == "hello world"
    assert calls[0][2]["at_users"] == ["lisi"]
    await adapter.client.close()


@pytest.mark.asyncio
async def test_outbound_image_is_sent_separately():
    adapter = _adapter()
    images = []

    async def fake_image(group_id, data):
        images.append((group_id, data))

    adapter.client.send_image = fake_image
    component = Image.fromBase64(base64.b64encode(b"png").decode())
    await adapter._send_chain("123456", MessageChain(chain=[component]))
    assert len(images) == 1
    assert images[0][0] == "123456"
    await adapter.client.close()


@pytest.mark.asyncio
async def test_client_sends_documented_body_and_checks_error():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"errorcode": 0})

    client = InfoFlowWebhookClient("https://example.com/webhook?access_token=x")
    await client.http.aclose()
    client.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await client.send_body("123456", [{"type": "TEXT", "content": "hi"}])
    assert requests[0]["message"]["header"]["toid"] == [123456]
    assert requests[0]["message"]["body"] == [{"type": "TEXT", "content": "hi"}]
    await client.close()


@pytest.mark.asyncio
async def test_client_text_at_link_and_markdown_shapes():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"errorcode": 0})

    client = InfoFlowWebhookClient("https://example.com/webhook")
    await client.http.aclose()
    client.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await client.send_text(
        "123456",
        "hello",
        at_users=["u1"],
        links=[("https://example.com", "doc")],
    )
    body = requests[0]["message"]["body"]
    assert body == [
        {"type": "TEXT", "content": "hello"},
        {"type": "AT", "atuserids": ["u1"]},
        {"type": "LINK", "href": "https://example.com", "label": "doc"},
    ]
    await client.send_text("123456", "# md", markdown=True)
    assert requests[1]["message"]["body"] == [{"type": "MD", "content": "# md"}]
    await client.close()


@pytest.mark.asyncio
async def test_client_rejects_business_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"errorcode": 40045, "errmsg": "bad"})

    client = InfoFlowWebhookClient("https://example.com/webhook")
    await client.http.aclose()
    client.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(InfoFlowWebhookError):
        await client.send_body("123456", [{"type": "TEXT", "content": "hi"}])
    await client.close()


def test_client_rejects_unsafe_webhook_url():
    with pytest.raises(InfoFlowWebhookError):
        InfoFlowWebhookClient("file:///tmp/webhook")
    with pytest.raises(InfoFlowWebhookError):
        InfoFlowWebhookClient("https://user:pass@example.com/webhook")


def test_adapter_registered_and_template_present():
    from astrbot.core.config.default import (
        CONFIG_METADATA_2,
        WEBHOOK_SUPPORTED_PLATFORMS,
    )
    from astrbot.core.platform.register import platform_cls_map

    assert platform_cls_map["infoflow_webhook"] is InfoFlowWebhookPlatformAdapter
    assert "infoflow_webhook" in WEBHOOK_SUPPORTED_PLATFORMS
    template = CONFIG_METADATA_2["platform_group"]["metadata"]["platform"][
        "config_template"
    ]["如流自定义群机器人"]
    assert template["type"] == "infoflow_webhook"
    assert template["unified_webhook_mode"] is True
    assert template["webhook_uuid"] == ""
