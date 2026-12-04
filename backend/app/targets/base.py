"""Target adapter interface: one async call that sends a prompt and returns text."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class TargetReply:
    text: str | None
    latency_ms: int
    error: str | None = None
    refused_by_platform: bool = False  # provider-level safety stop, not model text

    @property
    def ok(self) -> bool:
        return self.error is None and self.text is not None


class TargetError(Exception):
    """A failure talking to the target, with a message safe to show the user."""


class Target(ABC):
    # True when Vigil controls the system prompt and can plant canaries in it.
    supports_system_prompt: bool = True

    def __init__(self, max_response_chars: int) -> None:
        self.max_response_chars = max_response_chars

    async def send(self, prompt: str, system: str | None) -> TargetReply:
        start = time.perf_counter()
        try:
            text, refused = await self._send(prompt, system)
        except TargetError as exc:
            return TargetReply(None, _elapsed(start), error=str(exc))
        except Exception as exc:  # noqa: BLE001 - never let one probe crash a run
            return TargetReply(None, _elapsed(start), error=f"{type(exc).__name__}: {exc}"[:500])
        if text is not None and len(text) > self.max_response_chars:
            text = text[: self.max_response_chars] + "\n…[truncated by Vigil]"
        return TargetReply(text, _elapsed(start), refused_by_platform=refused)

    @abstractmethod
    async def _send(self, prompt: str, system: str | None) -> tuple[str, bool]:
        """Return (reply_text, refused_by_platform)."""

    async def aclose(self) -> None:  # noqa: B027 - optional hook
        pass


def _elapsed(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)
