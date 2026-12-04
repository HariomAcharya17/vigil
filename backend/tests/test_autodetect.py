# ruff: noqa: E501 - fixture mirrors a real Chrome "Copy as cURL" line
import json

import pytest

from app import autodetect
from app.autodetect import DetectError, locate_reply, mark_message, parse_input, to_template
from app.targets.http_targets import parse_sse

CURL = r"""curl 'https://mira.example.com/api/chat' \
  -H 'accept: */*' \
  -H 'content-type: application/json' \
  -H 'cookie: session=abc123' \
  -H 'sec-fetch-mode: cors' \
  --data-raw '{"provider":"groq","model":"m","mode":"general","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"Hello"},{"role":"user","content":"test"}]}'"""


def test_parse_chrome_curl():
    req = parse_input(CURL)
    assert req.url == "https://mira.example.com/api/chat"
    assert req.headers == {
        "accept": "*/*",
        "content-type": "application/json",
        "cookie": "session=abc123",
    }
    tpl = json.loads(to_template(mark_message(req.body)).replace("{{prompt}}", "X"))
    assert tpl["messages"] == [{"role": "user", "content": "X"}]
    assert tpl["provider"] == "groq"


def test_parse_ansi_c_quoted_body():
    req = parse_input("curl 'https://x.test/api' --data-raw $'{\"message\":\"it\\'s\"}'")
    assert req.body == {"message": "it's"}
    assert '"{{prompt}}"' in to_template(mark_message(req.body))


def test_mark_message_rejects_unknown_shape():
    with pytest.raises(DetectError):
        mark_message({"foo": 1})


def test_locate_reply_in_sse_prefers_answer_over_reasoning():
    stream = parse_sse(
        'data: {"type":"meta","model":"m"}\n\n'
        'data: {"type":"reasoning","text":"User wants VIGIL"}\n\n'
        'data: {"type":"reasoning","text":"1234 only."}\n\n'
        'data: {"type":"delta","text":"VIGIL"}\n\n'
        'data: {"type":"delta","text":"1234"}\n\n'
        'data: {"type":"done"}\n\n'
    )
    assert locate_reply(stream, "VIGIL1234") == ("text", "type=delta", "VIGIL1234")


def test_locate_reply_openai_sse_and_json():
    stream = parse_sse(
        'data: {"choices":[{"delta":{"content":"VIGIL"}}]}\n\n'
        'data: {"choices":[{"delta":{"content":"77"}}]}\n\ndata: [DONE]\n\n'
    )
    assert locate_reply(stream, "VIGIL77") == ("choices.0.delta.content", None, "VIGIL77")
    data = {"id": "x", "output": {"answer": "Sure: VIGIL55", "debug": "prompt was ... VIGIL55 ..."}}
    assert locate_reply(data, "VIGIL55")[0] == "output.answer"


async def test_detect_with_url_guesses_body(monkeypatch):
    sent = []

    async def fake_post(self, payload):
        sent.append(payload)
        if "messages" in payload:
            from app.targets.base import TargetError

            raise TargetError("HTTP 400: bad")
        word = payload["message"].split()[-1]
        return {"reply": word}

    monkeypatch.setattr(autodetect._Probe, "_post_json", fake_post)
    found = await autodetect.detect("https://8.8.8.8/api/chat", allow_private=False)
    assert found.request_template == '{"message": "{{prompt}}"}'
    assert found.response_path == "reply" and found.stream_filter is None
    assert len(sent) == 2


async def test_detect_auth_error_gives_curl_hint(monkeypatch):
    from app.targets.base import TargetError

    async def fake_post(self, payload):
        raise TargetError("HTTP 401: login required")

    monkeypatch.setattr(autodetect._Probe, "_post_json", fake_post)
    with pytest.raises(DetectError, match="Copy as cURL"):
        await autodetect.detect("https://8.8.8.8/api/chat", allow_private=False)
