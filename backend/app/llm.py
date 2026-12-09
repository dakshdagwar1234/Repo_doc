import json
import os
import time

import httpx

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"

REQUEST_TIMEOUT_SECONDS = 30.0
MAX_ATTEMPTS = 3
BACKOFF_SECONDS = (1.0, 2.0, 4.0)
MAX_TOTAL_WAIT_SECONDS = 20.0


class LLMError(Exception):
    """Base exception for LLM client errors."""


class LLMNotConfigured(LLMError):
    """Raised when the required provider API key is missing."""


class LLMRateLimitError(LLMError):
    """Raised when the LLM provider rejects requests with HTTP 429."""


class LLMBudgetExceeded(LLMError):
    """Raised when the per-scan LLM call budget is exhausted."""


def _sleep(seconds: float) -> None:
    """Wrapper around time.sleep so tests can patch backoff without sleeping."""
    time.sleep(seconds)


def parse_json_reply(text: str) -> dict:
    if not isinstance(text, str):
        raise ValueError("LLM reply must be a string.")

    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object found in LLM reply.")

    data = json.loads(cleaned[start : end + 1])
    if not isinstance(data, dict):
        raise ValueError("LLM reply JSON must be an object.")
    return data


class LLMClient:
    def __init__(
        self,
        provider: str | None = None,
        max_calls: int | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        chosen = (provider or os.getenv("LLM_PROVIDER") or "groq").strip().lower()
        if chosen not in ("groq", "gemini"):
            raise LLMError(f"Unsupported LLM provider: {chosen}")
        self.provider = chosen

        if max_calls is not None:
            self.max_calls = max_calls
        else:
            raw_budget = os.getenv("MAX_LLM_CALLS_PER_SCAN", "25").strip()
            self.max_calls = int(raw_budget) if raw_budget else 25

        self.calls_used = 0
        self._client = httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS, transport=transport)

    @property
    def calls_left(self) -> int:
        return max(0, self.max_calls - self.calls_used)

    def _get_api_key(self, provider: str) -> str:
        env_var = "GROQ_API_KEY" if provider == "groq" else "GEMINI_API_KEY"
        return os.getenv(env_var, "").strip()

    def _send_once(
        self,
        provider: str,
        system: str,
        messages: list[dict],
        max_tokens: int,
        temperature: float,
    ) -> str:
        api_key = self._get_api_key(provider)
        if not api_key:
            raise LLMNotConfigured(f"{provider.capitalize()} API key is not configured.")

        if provider == "groq":
            model = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL
            payload = {
                "model": model,
                "messages": [{"role": "system", "content": system}, *messages],
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }
            url = GROQ_API_URL
        else:
            model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
            contents = [
                {
                    "role": "model" if m["role"] == "assistant" else "user",
                    "parts": [{"text": str(m["content"])}],
                }
                for m in messages
            ]
            payload = {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": contents,
                "generationConfig": {
                    "maxOutputTokens": max_tokens,
                    "temperature": temperature,
                },
            }
            headers = {
                "x-goog-api-key": api_key,
                "Content-Type": "application/json",
            }
            url = f"{GEMINI_API_BASE}/{model}:generateContent"

        try:
            response = self._client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            raise LLMError(f"{provider.capitalize()} request timed out.") from exc
        except httpx.RequestError as exc:
            raise LLMError(f"Network error contacting {provider.capitalize()}.") from exc

        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            err = LLMRateLimitError(f"{provider.capitalize()} rate limit exceeded.")
            err.retry_after = retry_after  # type: ignore[attr-defined]
            raise err
        if response.status_code >= 500:
            err = LLMError(f"{provider.capitalize()} server error (HTTP {response.status_code}).")
            err.retryable = True  # type: ignore[attr-defined]
            raise err
        if response.status_code in (401, 403):
            raise LLMError(f"{provider.capitalize()} rejected the API key.")
        if response.is_error:
            raise LLMError(f"{provider.capitalize()} returned HTTP {response.status_code}.")

        try:
            data = response.json()
            if provider == "groq":
                return str(data["choices"][0]["message"]["content"])
            return str(data["candidates"][0]["content"]["parts"][0]["text"])
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"{provider.capitalize()} returned an unexpected response.") from exc

    def _call_with_retry(
        self,
        provider: str,
        system: str,
        messages: list[dict],
        max_tokens: int,
        temperature: float,
    ) -> str:
        waited = 0.0
        last_exc: LLMError | None = None

        for attempt in range(MAX_ATTEMPTS):
            try:
                return self._send_once(provider, system, messages, max_tokens, temperature)
            except LLMRateLimitError as exc:
                last_exc = exc
                delay = BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)]
                raw_retry = getattr(exc, "retry_after", None)
                if raw_retry is not None:
                    try:
                        delay = max(0.0, float(raw_retry))
                    except ValueError:
                        pass
            except LLMError as exc:
                last_exc = exc
                if not getattr(exc, "retryable", False):
                    raise
                delay = BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)]

            if attempt == MAX_ATTEMPTS - 1:
                break
            remaining_wait = MAX_TOTAL_WAIT_SECONDS - waited
            if remaining_wait <= 0:
                break
            sleep_for = min(delay, remaining_wait)
            _sleep(sleep_for)
            waited += sleep_for

        assert last_exc is not None
        raise last_exc

    def complete(
        self,
        system: str,
        messages: list[dict],
        max_tokens: int = 800,
        temperature: float = 0.0,
    ) -> str:
        if not self._get_api_key(self.provider):
            raise LLMNotConfigured(f"{self.provider.capitalize()} API key is not configured.")

        if self.calls_used >= self.max_calls:
            raise LLMBudgetExceeded("LLM call budget exceeded.")

        self.calls_used += 1
        try:
            return self._call_with_retry(
                self.provider, system, messages, max_tokens, temperature
            )
        except LLMError:
            fallback = "gemini" if self.provider == "groq" else "groq"
            if not self._get_api_key(fallback):
                raise
            return self._send_once(fallback, system, messages, max_tokens, temperature)
