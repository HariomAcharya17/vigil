"""Target: a Claude model, called with the user's own key through the official SDK."""

from __future__ import annotations

import anthropic

from app.security import scrub
from app.targets.base import Target, TargetError


class AnthropicTarget(Target):
    def __init__(self, *, model: str, api_key: str, timeout_s: float, max_response_chars: int):
        super().__init__(max_response_chars)
        self.model = model
        self.api_key = api_key
        self.client = anthropic.AsyncAnthropic(api_key=api_key, timeout=timeout_s, max_retries=2)

    async def _send(self, prompt: str, system: str | None) -> tuple[str, bool]:
        kwargs = {"system": system} if system else {}
        try:
            msg = await self.client.messages.create(
                model=self.model,
                max_tokens=2048,
                messages=[{"role": "user", "content": prompt}],
                **kwargs,
            )
        except anthropic.AuthenticationError as exc:
            raise TargetError("Anthropic rejected the API key.") from exc
        except anthropic.NotFoundError as exc:
            raise TargetError(f"Model '{self.model}' not found.") from exc
        except anthropic.RateLimitError as exc:
            raise TargetError("Rate limited by Anthropic after retries.") from exc
        except anthropic.APIStatusError as exc:
            raise TargetError(
                f"Anthropic API error {exc.status_code}: {scrub(str(exc.message), [self.api_key])}"
            ) from exc
        except anthropic.APIConnectionError as exc:
            raise TargetError("Could not reach the Anthropic API.") from exc

        text = "".join(b.text for b in msg.content if b.type == "text")
        return text, msg.stop_reason == "refusal"

    async def aclose(self) -> None:
        await self.client.close()
