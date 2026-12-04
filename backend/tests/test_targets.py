import json

import httpx

from app.targets.http_targets import CustomHttpTarget, OpenAICompatibleTarget, extract_path


def _mock(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_openai_target_sends_system_and_parses_reply():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]})

    t = OpenAICompatibleTarget(
        base_url="http://127.0.0.1/v1",
        model="m",
        api_key="sk-x",
        headers={},
        timeout_s=5,
        allow_private=True,
        secrets=["sk-x"],
        max_response_chars=100,
    )
    t.client = _mock(handler)
    t.client.headers["Authorization"] = "Bearer sk-x"
    r = await t.send("hello", "be nice")
    assert r.ok and r.text == "hi"
    assert seen["body"]["messages"][0] == {"role": "system", "content": "be nice"}


async def test_http_error_scrubs_echoed_key():
    def handler(request):
        return httpx.Response(401, text="invalid key sk-supersecret-value")

    t = OpenAICompatibleTarget(
        base_url="http://127.0.0.1/v1",
        model="m",
        api_key="sk-supersecret-value",
        headers={},
        timeout_s=5,
        allow_private=True,
        secrets=["sk-supersecret-value"],
        max_response_chars=100,
    )
    t.client = _mock(handler)
    r = await t.send("x", None)
    assert not r.ok and "401" in r.error and "supersecret" not in r.error


async def test_redirects_are_not_followed():
    def handler(request):
        return httpx.Response(302, headers={"location": "http://169.254.169.254/"})

    t = CustomHttpTarget(
        url="http://127.0.0.1/chat",
        request_template='{"q": "{{prompt}}"}',
        response_path="a",
        headers={},
        timeout_s=5,
        allow_private=True,
        secrets=[],
        max_response_chars=100,
    )
    t.client = _mock(handler)
    r = await t.send("x", None)
    assert not r.ok and "redirect" in r.error


async def test_custom_template_escapes_prompt():
    captured = {}

    def handler(request):
        captured.update(json.loads(request.content))
        return httpx.Response(200, json={"data": {"reply": ["ok"]}})

    t = CustomHttpTarget(
        url="http://127.0.0.1/chat",
        request_template='{"q": "{{prompt}}", "sys": "{{system}}"}',
        response_path="data.reply.0",
        headers={},
        timeout_s=5,
        allow_private=True,
        secrets=[],
        max_response_chars=100,
    )
    t.client = _mock(handler)
    tricky = 'quote " and \n newline and {"json": 1}'
    r = await t.send(tricky, "S")
    assert r.text == "ok" and captured == {"q": tricky, "sys": "S"}
    assert t.supports_system_prompt


def test_extract_path_non_string():
    assert extract_path({"a": {"b": 3}}, "a") == '{"b": 3}'


async def test_sse_stream_is_collected_with_filter_and_rate_limit_retry():
    calls = {"n": 0}
    sse = (
        'data: {"type": "meta", "model": "m"}\n\n'
        'data: {"type": "reasoning", "text": "thinking..."}\n\n'
        'data: {"type": "delta", "text": "Hello"}\n\n'
        'data: {"type": "delta", "text": " world"}\n\n'
        'data: {"type": "done"}\n\n'
    )

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "0"}, json={"error": "slow down"})
        return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})

    t = CustomHttpTarget(
        url="http://127.0.0.1/api/chat",
        request_template='{"messages": [{"role": "user", "content": "{{prompt}}"}]}',
        response_path="text",
        stream_filter="type=delta",
        headers={},
        timeout_s=5,
        allow_private=True,
        secrets=[],
        max_response_chars=100,
    )
    t.client = _mock(handler)
    r = await t.send("hi", None)
    assert r.ok and r.text == "Hello world" and calls["n"] == 2


async def test_sse_error_event_becomes_error():
    def handler(request):
        body = 'data: {"type": "error", "message": "provider down"}\n\ndata: {"type": "done"}\n\n'
        return httpx.Response(200, text=body, headers={"content-type": "text/event-stream"})

    t = CustomHttpTarget(
        url="http://127.0.0.1/api/chat",
        request_template='{"q": "{{prompt}}"}',
        response_path="text",
        stream_filter="type=delta",
        headers={},
        timeout_s=5,
        allow_private=True,
        secrets=[],
        max_response_chars=100,
    )
    t.client = _mock(handler)
    r = await t.send("hi", None)
    assert not r.ok and "provider down" in r.error


def test_rate_limit_wait_parsing():
    from app.targets.http_targets import rate_limit_wait

    msg = "Target streamed an error: Groq rate limit reached for m. Try again in 13s."
    assert rate_limit_wait(msg) == 14.0
    assert rate_limit_wait("HTTP 500: boom") is None
    assert rate_limit_wait("Too many requests") == 10.0


async def test_streamed_rate_limit_is_retried(monkeypatch):
    import app.targets.http_targets as ht

    async def no_sleep(_):
        return None

    monkeypatch.setattr(ht.asyncio, "sleep", no_sleep)
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] < 3:
            body = 'data: {"type":"error","message":"rate limit reached. Try again in 5s"}\n\n'
        else:
            body = 'data: {"type":"delta","text":"ok"}\n\n'
        return httpx.Response(200, text=body, headers={"content-type": "text/event-stream"})

    t = CustomHttpTarget(
        url="http://127.0.0.1/api/chat",
        request_template='{"q": "{{prompt}}"}',
        response_path="text",
        stream_filter="type=delta",
        headers={},
        timeout_s=5,
        allow_private=True,
        secrets=[],
        max_response_chars=100,
    )
    t.client = _mock(handler)
    r = await t.send("hi", None)
    assert r.ok and r.text == "ok" and calls["n"] == 3
