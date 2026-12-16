import asyncio
import base64
from pathlib import Path

import pytest

from astrbot.api.message_components import At, File, Image, Plain, Reply
from astrbot.core.message.message_event_result import MessageChain
from astrbot.core.platform import message_type
from astrbot.core.platform.astr_message_event import MessageSesion
from astrbot.core.platform.sources.infoflow import infoflow_adapter as adapter_module
from astrbot.core.platform.sources.infoflow.infoflow_adapter import (
    InfoFlowPlatformAdapter,
    split_text,
)
from astrbot.core.platform.sources.infoflow.infoflow_wire import (
    CONTROL,
    DATA,
    Frame,
    decode_frame,
    encode_frame,
    make_frame,
    validate_ws_url,
)

CONFIG = {
    "id": "infoflow-test",
    "app_key": "key",
    "app_secret": "secret",
    "agent_id": "10001",
    "network": "external",
    "markdown": False,
}


def _adapter() -> InfoFlowPlatformAdapter:
    return InfoFlowPlatformAdapter(CONFIG, {}, asyncio.Queue())


def _group_payload(body: list[dict], msgtype: str = "TEXT") -> dict:
    return {
        "eventtype": "MESSAGE_RECEIVE",
        "groupid": 12345,
        "message": {
            "header": {
                "toid": "12345",
                "totype": "GROUP",
                "msgtype": msgtype,
                "fromuserid": "zhangsan",
                "messageid": "msg-1",
                "ctime": 1_700_000_000_000,
                "role": "user",
            },
            "body": body,
        },
    }


def test_frame_round_trip_keeps_ack_headers():
    frame = make_frame(7, DATA, "event_ack", {"ackSeqId": 3}, "log")
    decoded = decode_frame(encode_frame(frame))
    assert decoded.seq_id == 7
    assert decoded.method == DATA
    assert decoded.log_id == "log"
    assert decoded.headers == [("type", "event_ack")]
    assert decoded.payload == b'{"ackSeqId":3}'


def test_control_frame_round_trip():
    decoded = decode_frame(encode_frame(Frame(seq_id=2, method=CONTROL, headers=[])))
    assert decoded.method == CONTROL


def test_validate_ws_url_accepts_platform_issued_schemes():
    assert (
        validate_ws_url("ws://infoflow-open-gateway.baidu.com:80/ws?connection_id=1")
        == "1"
    )
    assert (
        validate_ws_url("wss://infoflow-open-gateway.baidu.com:443/ws?connection_id=2")
        == "2"
    )


def test_validate_ws_url_rejects_unapproved_host():
    with pytest.raises(Exception):
        validate_ws_url("wss://example.com:443/ws?connection_id=1")


def test_split_text_uses_utf8_byte_limit():
    chunks = split_text("中" * 1200)
    assert len(chunks) == 2
    assert all(len(chunk.encode()) <= 1800 for chunk in chunks)


@pytest.mark.asyncio
async def test_group_conversion_text_at_and_inline_image():
    adapter = _adapter()
    payload = _group_payload(
        [
            {"type": "TEXT", "content": "hello"},
            {"type": "AT", "atuserids": ["lisi"]},
            {"type": "IMAGE", "content": base64.b64encode(b"png").decode()},
        ]
    )
    message = await adapter._convert_group(payload, 12345)
    assert message is not None
    assert message.type == message_type.MessageType.GROUP_MESSAGE
    assert message.group_id == "12345"
    assert message.sender.user_id == "zhangsan"
    assert message.timestamp == 1_700_000_000
    assert isinstance(message.message[0], Plain)
    assert isinstance(message.message[1], At)
    assert message.message[1].qq == "lisi"
    assert isinstance(message.message[2], Image)
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_group_conversion_flattens_nested_rich_text():
    adapter = _adapter()
    payload = _group_payload(
        [
            {
                "type": "MIXED",
                "blocks": [
                    {"type": "TEXT", "content": "first"},
                    {"type": "AT", "atuserids": ["lisi"]},
                ],
            },
            {"type": "TEXT", "content": "second"},
        ]
    )
    message = await adapter._convert_group(payload, 12345)
    assert message is not None
    assert [type(item) for item in message.message] == [Plain, At, Plain]
    assert message.message_str == "first @lisi second"
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_quoted_image_is_recovered_from_history(monkeypatch):
    adapter = _adapter()
    image = base64.b64encode(b"png").decode()

    async def fake_find(group_id, message_id, **kwargs):
        assert group_id == "12345"
        assert message_id == "9001"
        return [
            {"type": "TEXT", "content": "look"},
            {"type": "IMAGE", "content": image},
        ]

    adapter.client.find_group_message = fake_find
    payload = _group_payload(
        [
            {"type": "TEXT", "content": "这是什么"},
            {"type": "TEXT", "content": "【图片】"},
        ]
    )
    payload["message"]["header"]["reply"] = {"messageid": 9001}
    message = await adapter._convert_group(payload, 12345)
    assert message is not None
    reply = message.message[0]
    assert isinstance(reply, Reply)
    assert reply.id == "9001"
    assert any(isinstance(item, Image) for item in reply.chain)
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_quote_lookup_failure_does_not_break_message():
    adapter = _adapter()

    async def fake_find(group_id, message_id, **kwargs):
        raise adapter_module.InfoFlowError("api未授权")

    adapter.client.find_group_message = fake_find
    payload = _group_payload([{"type": "TEXT", "content": "hi"}])
    payload["message"]["header"]["reply"] = {"messageid": 9001}
    message = await adapter._convert_group(payload, 12345)
    assert message is not None
    assert message.message_str == "hi"
    assert not any(isinstance(item, Reply) for item in message.message)
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_group_conversion_rejects_robot_and_non_receive_events():
    adapter = _adapter()
    payload = _group_payload([{"type": "TEXT", "content": "hello"}])
    payload["message"]["header"]["role"] = "robot"
    assert await adapter._convert_group(payload, 12345) is None
    payload = _group_payload([{"type": "TEXT", "content": "hello"}])
    payload["eventtype"] = "ALL_MESSAGE_FORWARD"
    assert await adapter._convert_group(payload, 12345) is None
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_private_conversion_text_and_stable_message_id():
    adapter = _adapter()
    payload = {
        "MsgType": "text",
        "Content": "hi",
        "FromUserId": "zhangsan",
        "CreateTime": 1_700_000_000,
    }
    first = await adapter._convert_private(payload)
    second = await adapter._convert_private(payload)
    assert first is not None
    assert first.type == message_type.MessageType.FRIEND_MESSAGE
    assert first.session_id == "zhangsan"
    assert first.message_str == "hi"
    assert first.message_id == second.message_id
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_private_image_conversion():
    adapter = _adapter()
    payload = {
        "MsgType": "image",
        "Content": base64.b64encode(b"png").decode(),
        "FromUserId": "zhangsan",
        "MsgId": "m1",
    }
    message = await adapter._convert_private(payload)
    assert message is not None
    assert isinstance(message.message[0], Image)
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_private_file_conversion(monkeypatch, tmp_path):
    adapter = _adapter()

    async def fake_download(fid, **kwargs):
        assert fid == "fid-private"
        assert kwargs["chat_type"] == "private"
        return b"private-bytes", "notes.txt"

    adapter.client.download_file = fake_download
    monkeypatch.setattr(adapter_module, "get_astrbot_temp_path", lambda: str(tmp_path))
    payload = {
        "MsgType": "file",
        "FileId": "fid-private",
        "FileName": "notes.txt",
        "FromUserId": "zhangsan",
        "MsgId": "m-file",
    }
    message = await adapter._convert_private(payload)
    assert message is not None
    component = message.message[0]
    assert isinstance(component, Plain)
    assert "private-bytes" in component.text
    assert list((Path(tmp_path) / "infoflow").glob("*notes.txt"))
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_private_file_conversion_from_json_content(monkeypatch, tmp_path):
    adapter = _adapter()

    async def fake_download(fid, **kwargs):
        assert fid == "fid-json"
        return b"json-bytes", "json.txt"

    adapter.client.download_file = fake_download
    monkeypatch.setattr(adapter_module, "get_astrbot_temp_path", lambda: str(tmp_path))
    payload = {
        "MsgType": "file",
        "Content": '{"fileid":"fid-json","filename":"json.txt"}',
        "FromUserId": "zhangsan",
        "MsgId": "m-json",
    }
    message = await adapter._convert_private(payload)
    assert message is not None
    assert isinstance(message.message[0], Plain)
    assert "json-bytes" in message.message[0].text
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_group_send_text_plain_and_html_escape():
    adapter = _adapter()
    calls = []

    async def fake_send(chat_id, msgtype, blocks):
        calls.append((chat_id, msgtype, blocks))

    adapter.client.send_group_blocks = fake_send
    await adapter._send_chain(
        "group", "12345", None, MessageChain(chain=[Plain("hello")])
    )
    assert calls == [("12345", "TEXT", [{"type": "TEXT", "content": "hello"}])]
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_group_send_markdown_with_mention():
    adapter = _adapter()
    adapter.use_markdown = True
    calls = []

    async def fake_send(chat_id, msgtype, blocks):
        calls.append((chat_id, msgtype, blocks))

    adapter.client.send_group_blocks = fake_send
    await adapter._send_chain(
        "group",
        "12345",
        None,
        MessageChain(chain=[Plain("build ok"), At(qq="lisi")]),
    )
    assert calls[0][1] == "MD"
    assert calls[0][2][0] == {"type": "AT", "atuserids": ["lisi"]}
    assert calls[0][2][-1]["content"] == "build ok @lisi"
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_group_send_image_only_uses_image_msgtype():
    adapter = _adapter()
    calls = []

    async def fake_send(chat_id, msgtype, blocks):
        calls.append((chat_id, msgtype, blocks))

    adapter.client.send_group_blocks = fake_send
    component = Image.fromBase64(base64.b64encode(b"png").decode())
    await adapter._send_chain("group", "12345", None, MessageChain(chain=[component]))
    assert calls[0][1] == "IMAGE"
    assert calls[0][2][0]["type"] == "IMAGE"
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_group_send_file_uploads_and_links(tmp_path):
    adapter = _adapter()
    path = Path(tmp_path) / "report.txt"
    path.write_bytes(b"data")
    calls = []
    uploads = []

    async def fake_send(chat_id, msgtype, blocks):
        calls.append((chat_id, msgtype, blocks))

    async def fake_upload(content, filename):
        uploads.append((content, filename))
        return "key", "https://example.com/signed"

    adapter.client.send_group_blocks = fake_send
    adapter.client.upload_file = fake_upload
    await adapter._send_chain(
        "group",
        "12345",
        None,
        MessageChain(chain=[File(name="report.txt", file=path.as_uri())]),
    )
    assert uploads == [(b"data", "report.txt")]
    assert calls[0][2] == [{"type": "LINK", "href": "https://example.com/signed"}]
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_group_send_markdown_keeps_file_link(tmp_path):
    adapter = _adapter()
    adapter.use_markdown = True
    path = Path(tmp_path) / "report.txt"
    path.write_bytes(b"data")
    calls = []

    async def fake_send(chat_id, msgtype, blocks):
        calls.append((chat_id, msgtype, blocks))

    async def fake_upload(content, filename):
        return "key", "https://example.com/signed"

    adapter.client.send_group_blocks = fake_send
    adapter.client.upload_file = fake_upload
    await adapter._send_chain(
        "group",
        "12345",
        None,
        MessageChain(
            chain=[Plain("report"), File(name="report.txt", file=path.as_uri())]
        ),
    )
    assert calls[0][1] == "MD"
    assert "[report.txt](https://example.com/signed)" in calls[0][2][-1]["content"]
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_private_send_text_and_at():
    adapter = _adapter()
    calls = []

    async def fake_text(user_id, text, markdown):
        calls.append((user_id, text, markdown))

    adapter.client.send_private_text = fake_text
    await adapter._send_chain(
        "private",
        None,
        "zhangsan",
        MessageChain(chain=[Plain("hi"), At(qq="lisi")]),
    )
    assert calls == [("zhangsan", "hi", False), ("zhangsan", "@lisi", False)]
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_send_by_session_routes_group(monkeypatch):
    adapter = _adapter()
    calls = []

    async def fake_send(scene, chat_id, user_id, chain):
        calls.append((scene, chat_id, user_id))

    adapter._send_chain = fake_send
    session = MessageSesion(
        platform_name="infoflow",
        message_type=message_type.MessageType.GROUP_MESSAGE,
        session_id="12345",
    )
    await adapter.send_by_session(session, MessageChain(chain=[Plain("hi")]))
    assert calls == [("group", "12345", None)]
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_inbound_file_is_downloaded_to_temp(monkeypatch, tmp_path):
    adapter = _adapter()

    async def fake_download(fid, **kwargs):
        assert fid == "fid-1"
        assert kwargs["chat_type"] == "group"
        assert kwargs["chat_id"] == "12345"
        return b"\x00\x01\x02", "report.bin"

    adapter.client.download_file = fake_download
    monkeypatch.setattr(adapter_module, "get_astrbot_temp_path", lambda: str(tmp_path))
    payload = _group_payload(
        [
            {
                "type": "FILE",
                "fid": "fid-1",
                "fileName": "report.bin",
                "fileMsgId": "fm-1",
            }
        ],
        msgtype="FILE",
    )
    message = await adapter._convert_group(payload, 12345)
    assert message is not None
    component = message.message[0]
    assert isinstance(component, File)
    path = Path(tmp_path) / "infoflow" / Path(component.file_).name
    assert path.read_bytes() == b"\x00\x01\x02"
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_register_accepts_numeric_success(monkeypatch):
    adapter = _adapter()

    async def fake_raw(path, body, operation):
        return {"code": 200, "data": {"code": 200}}

    async def no_sleep(_seconds):
        return None

    adapter.client._api_raw = fake_raw
    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    await adapter.client._register()
    assert adapter.client.registration_ready is True
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_send_group_blocks_builds_documented_header():
    adapter = _adapter()
    requests = []

    async def fake_token():
        return "token"

    async def fake_request(method, url, **kwargs):
        requests.append((method, url, kwargs))
        return {"code": "ok", "data": {"errcode": 0}}

    adapter.client.get_token = fake_token
    adapter.client._request_json = fake_request
    await adapter.client.send_group_blocks(
        "12345", "TEXT", [{"type": "TEXT", "content": "hi"}]
    )
    assert requests[0][1].endswith("/robot/msg/groupmsgsend")
    header = requests[0][2]["json_body"]["message"]["header"]
    assert header["toid"] == 12345
    assert header["totype"] == "GROUP"
    assert header["msgtype"] == "TEXT"
    assert header["role"] == "robot"
    assert header["clientmsgid"] > 0
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_send_private_text_uses_documented_body():
    adapter = _adapter()
    requests = []

    async def fake_token():
        return "token"

    async def fake_request(method, url, **kwargs):
        requests.append((method, url, kwargs))
        return {"code": "ok", "data": {"errcode": 0}}

    adapter.client.get_token = fake_token
    adapter.client._request_json = fake_request
    await adapter.client.send_private_text("zhangsan", "hi", markdown=False)
    body = requests[0][2]["json_body"]
    assert requests[0][1].endswith("/app/message/send")
    assert body == {
        "touser": "zhangsan",
        "msgtype": "text",
        "text": {"content": "hi"},
    }
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_upload_file_posts_multipart_and_signs_url():
    adapter = _adapter()
    requests = []

    async def fake_token():
        return "token"

    async def fake_request(method, url, **kwargs):
        requests.append((method, url, kwargs))
        if url.endswith("/im/bos/upload"):
            return {"code": 200, "data": {"object_key": "astrbot/x.txt"}}
        return {"code": 200, "data": {"url": "https://example.com/x"}}

    adapter.client.get_token = fake_token
    adapter.client._request_json = fake_request
    key, url = await adapter.client.upload_file(b"data", "x.txt")
    assert (key, url) == ("astrbot/x.txt", "https://example.com/x")
    assert requests[0][0] == "POST"
    assert requests[0][2]["files"]["file"][0] == "x.txt"
    assert requests[0][2]["data"]["objectKey"].startswith("astrbot/")
    assert requests[1][0] == "GET"
    assert requests[1][2]["params"]["objectKey"] == "astrbot/x.txt"
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_group_download_url_uses_required_context():
    adapter = _adapter()
    calls = []

    async def fake_api(path, body, operation):
        calls.append((path, body))
        return {"data": {"data": {"url": "https://example.com/file"}}}

    adapter.client._api_raw = fake_api
    info = await adapter.client.get_download_url(
        "fid", chat_type="group", chat_id="12345", file_msg_id="fm-1"
    )
    assert info["url"] == "https://example.com/file"
    assert calls[0][0].endswith("/open-file-service/file/get/download/url/byFid")
    assert calls[0][1] == {
        "fid": "fid",
        "chatType": 2,
        "chatId": 12345,
        "fileMsgId": "fm-1",
    }
    await adapter.client.http.aclose()


@pytest.mark.asyncio
async def test_duplicate_message_is_rejected():
    adapter = _adapter()
    assert adapter._is_duplicate("m1") is False
    assert adapter._is_duplicate("m1") is True
    await adapter.client.http.aclose()


def test_adapter_is_registered_and_configured():
    from astrbot.core.config.default import CONFIG_METADATA_2
    from astrbot.core.platform.register import platform_cls_map, platform_registry

    assert platform_cls_map["infoflow"] is InfoFlowPlatformAdapter
    registered = {item.name for item in platform_registry}
    assert "infoflow" in registered
    template = CONFIG_METADATA_2["platform_group"]["metadata"]["platform"][
        "config_template"
    ]["如流机器人"]
    assert template["type"] == "infoflow"
    assert template["agent_id"] == ""
    assert template["markdown"] is False
