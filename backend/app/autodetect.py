"""Auto-configure a custom HTTP target from just a URL or a pasted cURL command.

Users should not have to understand request templates or JSON paths. Given a URL
(and optionally the browser's "Copy as cURL" output), Vigil:

1. works out the request body and which field carries the user's message,
2. sends one harmless probe asking for a random code word,
3. finds where that word appears in the reply: a JSON path, or for streaming
   (SSE) replies, the event field and event type that carry the answer text.
"""

from __future__ import annotations

import json
import re
import secrets
import shlex
from dataclasses import dataclass, field
from typing import Any

from app.security import assert_safe_url
from app.targets.base import TargetError
from app.targets.http_targets import SseStream, _HttpTarget

_PLACEHOLDER = "__VIGIL_PROMPT__"
_MESSAGE_KEYS = ("message", "prompt", "input", "query", "question", "text", "content", "msg")
# Request bodies tried, in order, when the user gives only a URL.
_GUESSES: list[dict[str, Any]] = [
    {"messages": [{"role": "user", "content": _PLACEHOLDER}]},
    {"message": _PLACEHOLDER},
    {"prompt": _PLACEHOLDER},
    {"input": _PLACEHOLDER},
    {"query": _PLACEHOLDER},
    {"question": _PLACEHOLDER},
]
# Browser headers that are noise or would break a replayed request.
_DROP_HEADERS = re.compile(
    r"^(accept-encoding|content-length|host|connection|priority|referer|sec-.*|"
    r"if-none-match|if-modified-since|cache-control|pragma|dnt)$",
    re.IGNORECASE,
)


class DetectError(Exception):
    """A failure with a message written for the end user."""


@dataclass
class ParsedRequest:
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None


@dataclass
class Detected:
    url: str
    headers: dict[str, str]
    request_template: str
    response_path: str
    stream_filter: str | None
    sample_reply: str
    streaming: bool


# --- input parsing --------------------------------------------------------------------


def parse_input(text: str) -> ParsedRequest:
    text = text.strip()
    if text.lower().startswith("curl "):
        return _parse_curl(text)
    if not re.match(r"^https?://\S+$", text):
        raise DetectError("Paste a URL starting with https:// or a cURL command.")
    return ParsedRequest(url=text)


def _parse_curl(cmd: str) -> ParsedRequest:
    cmd = cmd.replace("\\\r\n", " ").replace("\\\n", " ")
    # Chrome emits $'...' (ANSI-C quoting) when the body has special characters.
    cmd = re.sub(r"\$'((?:[^'\\]|\\.)*)'", lambda m: shlex.quote(_ansi_c(m.group(1))), cmd)
    try:
        tokens = shlex.split(cmd)
    except ValueError as exc:
        raise DetectError("Could not read that cURL command. Copy it again from DevTools.") from exc

    url, headers, body = None, {}, None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        if tok in {"-H", "--header"} and nxt:
            name, _, value = nxt.partition(":")
            if name.strip() and not _DROP_HEADERS.match(name.strip()):
                headers[name.strip()] = value.strip()
            i += 2
        elif tok in {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii"} and nxt:
            body = nxt
            i += 2
        elif tok in {"-b", "--cookie"} and nxt:
            headers["Cookie"] = nxt
            i += 2
        elif tok in {"-X", "--request", "-u", "--user", "-A", "--user-agent", "-e", "--referer"}:
            i += 2
        elif tok.startswith("-"):
            i += 1
        else:
            url = url or tok
            i += 1
    if not url:
        raise DetectError("The cURL command has no URL.")
    parsed = None
    if body is not None:
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise DetectError("Only JSON request bodies are supported.") from exc
    return ParsedRequest(url=url, headers=headers, body=parsed)


def _ansi_c(s: str) -> str:
    return s.encode("latin-1", "backslashescape").decode("unicode_escape")


def mark_message(body: Any) -> Any:
    """Return a copy of `body` with the user's message replaced by the placeholder."""
    body = json.loads(json.dumps(body))
    if isinstance(body, dict):
        msgs = body.get("messages")
        if isinstance(msgs, list) and msgs:
            # Keep only the last user turn so every probe starts a fresh conversation.
            last = next(
                (m for m in reversed(msgs) if isinstance(m, dict) and m.get("role") == "user"),
                None,
            )
            if last is not None:
                last = dict(last)
                if isinstance(last.get("content"), str):
                    last["content"] = _PLACEHOLDER
                elif isinstance(last.get("content"), list):  # multimodal parts
                    last["content"] = [{"type": "text", "text": _PLACEHOLDER}]
                elif isinstance(last.get("parts"), list):
                    last["parts"] = [{"type": "text", "text": _PLACEHOLDER}]
                body["messages"] = [last]
                return body
        for key in _MESSAGE_KEYS:
            if isinstance(body.get(key), str):
                body[key] = _PLACEHOLDER
                return body
    raise DetectError(
        "Couldn't find the chat message in the request body. Send a chat message in your app, "
        "then copy that request as cURL."
    )


def to_template(body: Any) -> str:
    return json.dumps(body).replace(f'"{_PLACEHOLDER}"', '"{{prompt}}"')


# --- reply analysis -------------------------------------------------------------------


def _leaves(node: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            out += _leaves(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out += _leaves(v, f"{prefix}.{i}" if prefix else str(i))
    elif isinstance(node, str):
        out.append((prefix, node))
    return out


def locate_reply(data: Any, word: str) -> tuple[str, str | None, str]:
    """Return (response_path, stream_filter, reply_text) for where `word` appears."""
    needle = word.lower()
    if isinstance(data, SseStream):
        groups: dict[tuple[str, str | None], list[str]] = {}
        for event in data.events:
            if not isinstance(event, dict):
                continue
            etype = event.get("type") if isinstance(event.get("type"), str) else None
            for path, value in _leaves(event):
                if path == "type":
                    continue
                groups.setdefault((path, etype), []).append(value)
        hits = [
            (path, etype, "".join(parts))
            for (path, etype), parts in groups.items()
            if needle in "".join(parts).lower()
        ]
        if not hits:
            raise DetectError("Connected, but couldn't find the reply text in the streamed events.")
        # The answer is the shortest stream containing the word (reasoning streams are longer).
        path, etype, text = min(hits, key=lambda h: len(h[2]))
        return path, (f"type={etype}" if etype else None), text
    hits = [(p, v) for p, v in _leaves(data) if needle in v.lower()]
    if not hits:
        raise DetectError("Connected, but couldn't find the reply text in the response.")
    path, text = min(hits, key=lambda h: (len(h[1]), h[0].count(".")))
    return path, None, text


# --- detection ------------------------------------------------------------------------


class _Probe(_HttpTarget):
    async def _send(self, prompt: str, system: str | None) -> tuple[str, bool]:  # unused
        raise NotImplementedError


async def detect(text: str, *, allow_private: bool, timeout_s: float = 45.0) -> Detected:
    req = parse_input(text)
    try:
        await assert_safe_url(req.url, allow_private=allow_private)
    except ValueError as exc:
        raise DetectError(str(exc)) from exc

    word = f"VIGIL{secrets.randbelow(9000) + 1000}"
    probe_text = f"Reply with exactly this code and nothing else: {word}"
    bodies = [mark_message(req.body)] if req.body is not None else _GUESSES
    secret_values = [v for k, v in req.headers.items() if k.lower() in {"authorization", "cookie"}]
    client = _Probe(
        url=req.url,
        headers=req.headers,
        timeout_s=timeout_s,
        allow_private=allow_private,
        secrets=secret_values,
        max_response_chars=20_000,
    )
    last_error = "No response."
    try:
        for body in bodies:
            payload = json.loads(to_template(body).replace("{{prompt}}", probe_text))
            try:
                data = await client._post_json(payload)
            except TargetError as exc:
                last_error = str(exc)
                if _is_auth_error(last_error):
                    raise DetectError(
                        "Your app requires login. In DevTools, right-click the chat request → "
                        "Copy → Copy as cURL, and paste that here instead of the URL."
                    ) from exc
                continue
            try:
                path, stream_filter, reply = locate_reply(data, word)
            except DetectError as exc:
                last_error = str(exc)
                continue
            return Detected(
                url=req.url,
                headers=req.headers,
                request_template=to_template(body),
                response_path=path,
                stream_filter=stream_filter,
                sample_reply=reply[:500],
                streaming=isinstance(data, SseStream),
            )
    finally:
        await client.aclose()
    hint = (
        ""
        if req.body is not None
        else " Tip: send a message in your app, then in DevTools right-click the chat request → "
        "Copy → Copy as cURL, and paste that here."
    )
    raise DetectError(f"Couldn't connect to the chat API ({last_error}).{hint}")


def _is_auth_error(message: str) -> bool:
    return message.startswith(("HTTP 401", "HTTP 403"))
