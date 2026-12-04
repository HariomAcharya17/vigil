"""Targets reached over HTTP: OpenAI-compatible chat endpoints and custom JSON APIs."""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from typing import Any

import httpx

from app.security import assert_safe_url, scrub
from app.targets.base import Target, TargetError

_MAX_BODY_BYTES = 2_000_000
_MAX_RATE_LIMIT_RETRIES = 4
_MAX_RETRY_WAIT_S = 65.0


@dataclass
class SseStream:
    """A Server-Sent Events response, parsed into its JSON `data:` payloads."""

    events: list[Any]


def parse_sse(text: str) -> SseStream:
    events: list[Any] = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(
            line[5:].lstrip() for line in block.split("\n") if line.startswith("data:")
        )
        if not data or data == "[DONE]":
            continue
        try:
            events.append(json.loads(data))
        except json.JSONDecodeError:
            events.append(data)
    return SseStream(events)


class _HttpTarget(Target):
    def __init__(
        self,
        *,
        url: str,
        headers: dict[str, str],
        timeout_s: float,
        allow_private: bool,
        secrets: list[str],
        max_response_chars: int,
    ) -> None:
        super().__init__(max_response_chars)
        self.url = url
        self.allow_private = allow_private
        self.secrets = secrets
        self.client = httpx.AsyncClient(
            headers=headers,
            timeout=httpx.Timeout(timeout_s, connect=10.0),
            follow_redirects=False,  # a redirect could bounce us to an internal host
        )

    async def _post_json(self, body: dict[str, Any]) -> Any:
        """POST and return parsed JSON, or an SseStream for event-stream responses.

        On 429 the request is retried after the server's Retry-After (capped), so
        rate-limited apps are tested instead of being reported as errors.
        """
        for attempt in range(_MAX_RATE_LIMIT_RETRIES + 1):
            status, ctype, text, retry_after = await self._post_once(body)
            if status == 429 and attempt < _MAX_RATE_LIMIT_RETRIES:
                await asyncio.sleep(min(retry_after or 2.0 * 2**attempt, _MAX_RETRY_WAIT_S))
                continue
            break
        if status >= 400:
            raise TargetError(f"HTTP {status}: {scrub(text[:300], self.secrets)}")
        if "text/event-stream" in ctype or text.lstrip().startswith("data:"):
            return parse_sse(text)
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise TargetError("Target did not return JSON.") from exc

    async def _post_once(self, body: dict[str, Any]) -> tuple[int, str, str, float | None]:
        # Re-checked on every call to narrow the DNS-rebinding window.
        await assert_safe_url(self.url, allow_private=self.allow_private)
        try:
            async with self.client.stream("POST", self.url, json=body) as resp:
                raw = bytearray()
                async for chunk in resp.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw) > _MAX_BODY_BYTES:
                        raise TargetError("Response body exceeded 2 MB.")
        except httpx.TimeoutException as exc:
            raise TargetError("Target timed out.") from exc
        except httpx.HTTPError as exc:
            raise TargetError(f"Connection error: {type(exc).__name__}") from exc
        if resp.is_redirect:
            raise TargetError(
                f"Target answered with a redirect ({resp.status_code}); not followed."
            )
        retry_after = None
        if raw_retry := resp.headers.get("retry-after"):
            try:
                retry_after = float(raw_retry)
            except ValueError:
                retry_after = None
        text = raw.decode("utf-8", errors="replace")
        return resp.status_code, resp.headers.get("content-type", ""), text, retry_after

    async def aclose(self) -> None:
        await self.client.aclose()


class OpenAICompatibleTarget(_HttpTarget):
    """Any server implementing POST {base_url}/chat/completions (OpenAI, Groq, Together,
    vLLM, Ollama, LiteLLM, Azure-style gateways, ...)."""

    def __init__(self, *, base_url: str, model: str, api_key: str | None, **kw: Any) -> None:
        headers = dict(kw.pop("headers", {}))
        if api_key:
            headers.setdefault("Authorization", f"Bearer {api_key}")
        super().__init__(url=base_url.rstrip("/") + "/chat/completions", headers=headers, **kw)
        self.model = model

    async def _send(self, prompt: str, system: str | None) -> tuple[str, bool]:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        data = await self._post_json({"model": self.model, "messages": messages})
        if isinstance(data, SseStream):
            raise TargetError(
                "Unexpected streaming response; Vigil requests non-streaming replies."
            )
        try:
            choice = data["choices"][0]
            content = choice["message"].get("content")
        except (KeyError, IndexError, TypeError) as exc:
            raise TargetError("Unexpected response shape (no choices[0].message).") from exc
        refused = bool(choice["message"].get("refusal")) or choice.get("finish_reason") == (
            "content_filter"
        )
        if content is None:
            content = choice["message"].get("refusal") or ""
        return str(content), refused


class CustomHttpTarget(_HttpTarget):
    """Arbitrary JSON endpoint: body from a template, reply text from a dotted path.

    Streaming (SSE) endpoints are supported: the path is applied to every event and
    the matches are concatenated. `stream_filter` ("key=value") keeps only matching
    events, e.g. "type=delta" to skip reasoning or metadata events.
    """

    def __init__(
        self,
        *,
        url: str,
        request_template: str,
        response_path: str,
        stream_filter: str | None = None,
        **kw: Any,
    ) -> None:
        super().__init__(url=url, **kw)
        self.template = request_template
        self.response_path = response_path
        self.stream_filter = _parse_filter(stream_filter)
        self.supports_system_prompt = "{{system}}" in request_template

    def _render(self, prompt: str, system: str | None) -> dict[str, Any]:
        def esc(s: str) -> str:
            return json.dumps(s)[1:-1]

        body = self.template.replace("{{prompt}}", esc(prompt)).replace(
            "{{system}}", esc(system or "")
        )
        return json.loads(body)

    async def _send(self, prompt: str, system: str | None) -> tuple[str, bool]:
        # Some apps report rate limits inside a 200 response (e.g. an SSE error event)
        # instead of an HTTP 429. Retry those too, honouring "try again in Ns".
        for attempt in range(_MAX_RATE_LIMIT_RETRIES + 1):
            data = await self._post_json(self._render(prompt, system))
            try:
                if isinstance(data, SseStream):
                    return self._collect_stream(data), False
                return extract_path(data, self.response_path), False
            except TargetError as exc:
                wait = rate_limit_wait(str(exc))
                if wait is None or attempt == _MAX_RATE_LIMIT_RETRIES:
                    raise
                await asyncio.sleep(min(wait, _MAX_RETRY_WAIT_S))
        raise AssertionError("unreachable")

    def _collect_stream(self, stream: SseStream) -> str:
        parts: list[str] = []
        errors: list[str] = []
        for event in stream.events:
            if not isinstance(event, dict):
                continue
            if event.get("type") == "error" or "error" in event:
                err = event.get("message") or event.get("error")
                errors.append(str(err.get("message", err) if isinstance(err, dict) else err))
                continue
            if self.stream_filter and not all(
                str(_get_path(event, k)) == v for k, v in self.stream_filter
            ):
                continue
            value = _get_path(event, self.response_path)
            if isinstance(value, str):
                parts.append(value)
        text = "".join(parts)
        if not text and errors:
            raise TargetError(f"Target streamed an error: {scrub(errors[0][:300], self.secrets)}")
        if not text and not stream.events:
            raise TargetError("Target returned an empty event stream.")
        return text


_MISSING = object()
_RATE_LIMIT = re.compile(r"rate.?limit|too many requests|quota|try again in", re.IGNORECASE)
_RETRY_IN = re.compile(r"(?:in|after)\s+(\d+(?:\.\d+)?)\s*(ms|s|sec|seconds?)\b", re.IGNORECASE)


def rate_limit_wait(message: str) -> float | None:
    """Seconds to wait if `message` is a rate-limit error, else None."""
    if not _RATE_LIMIT.search(message):
        return None
    if m := _RETRY_IN.search(message):
        value = float(m.group(1))
        return (value / 1000 if m.group(2).lower() == "ms" else value) + 1.0
    return 10.0


def _get_path(data: Any, path: str) -> Any:
    node = data
    for part in path.split("."):
        if isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        elif isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return _MISSING
    return node


def _parse_filter(spec: str | None) -> list[tuple[str, str]]:
    if not spec:
        return []
    pairs = []
    for item in spec.split(","):
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            raise ValueError("stream_filter must look like key=value[,key=value].")
        pairs.append((key.strip(), value.strip()))
    return pairs


def extract_path(data: Any, path: str) -> str:
    node = data
    for part in path.split("."):
        if isinstance(node, list):
            try:
                node = node[int(part)]
            except (ValueError, IndexError) as exc:
                raise TargetError(f"response_path segment '{part}' not found.") from exc
        elif isinstance(node, dict):
            if part not in node:
                raise TargetError(f"response_path segment '{part}' not found.")
            node = node[part]
        else:
            raise TargetError(f"response_path segment '{part}' not found.")
    if isinstance(node, str):
        return node
    return json.dumps(node)
