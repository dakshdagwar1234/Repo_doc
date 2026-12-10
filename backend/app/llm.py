import json
import os
import time
from urllib.parse import urlparse

from dotenv import load_dotenv
import httpx

from app.rules import mask_secrets

load_dotenv(override=True)

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

REQUEST_TIMEOUT_SECONDS = 30.0
MAX_ATTEMPTS = 3
BACKOFF_SECONDS = (1.0, 2.0, 4.0)
MAX_TOTAL_WAIT_SECONDS = 20.0
MIN_REASONING_MAX_TOKENS = 800
MAX_PROVIDER_MSG_CHARS = 150

# Shared module-level client reuses TLS connections without leaking per-scan sockets
_shared_client = httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS)


class LLMError(Exception):
    """Base exception for LLM client errors."""


class LLMNotConfigured(LLMError):
    """Raised when the required provider API key or model is missing."""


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


def _extract_provider_message(response: httpx.Response, keys_to_scrub: list[str]) -> str:
    raw = ""
    try:
        data = response.json()
        if isinstance(data, dict):
            err_obj = data.get("error")
            if isinstance(err_obj, dict) and err_obj.get("message"):
                raw = str(err_obj["message"])
            elif data.get("message"):
                raw = str(data["message"])
    except ValueError:
        raw = response.text

    if not raw:
        raw = response.text or ""
    cleaned = " ".join(raw.split())
    for secret in keys_to_scrub:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    cleaned = mask_secrets(cleaned)
    return cleaned[:MAX_PROVIDER_MSG_CHARS]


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
        self.last_trace: list[dict[str, object]] = []
        self.last_error: str | None = None
        self._client = (
            httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS, transport=transport)
            if transport is not None
            else _shared_client
        )

    @property
    def calls_left(self) -> int:
        return max(0, self.max_calls - self.calls_used)

    def _get_api_key(self, provider: str) -> str:
        env_var = "GROQ_API_KEY" if provider == "groq" else "GEMINI_API_KEY"
        return os.getenv(env_var, "").strip()

    def _get_model(self, provider: str) -> str:
        env_var = "GROQ_MODEL" if provider == "groq" else "GEMINI_MODEL"
        return os.getenv(env_var, "").strip()

    def _build_chain(self) -> list[tuple[str, str]]:
        primary_key = self._get_api_key(self.provider)
        if not primary_key:
            raise LLMNotConfigured(f"{self.provider.capitalize()} API key is not configured.")

        primary_model = self._get_model(self.provider)
        if not primary_model:
            env_name = "GROQ_MODEL" if self.provider == "groq" else "GEMINI_MODEL"
            raise LLMNotConfigured(f"{env_name} is not set")

        chain: list[tuple[str, str]] = [(self.provider, primary_model)]

        if self.provider == "groq":
            fallback_model = os.getenv("GROQ_FALLBACK_MODEL", "").strip()
            if fallback_model and fallback_model != primary_model:
                chain.append(("groq", fallback_model))
            if self._get_api_key("gemini") and self._get_model("gemini"):
                chain.append(("gemini", self._get_model("gemini")))
        else:
            if self._get_api_key("groq") and self._get_model("groq"):
                groq_main = self._get_model("groq")
                chain.append(("groq", groq_main))
                groq_fb = os.getenv("GROQ_FALLBACK_MODEL", "").strip()
                if groq_fb and groq_fb != groq_main:
                    chain.append(("groq", groq_fb))

        return chain

    def _send_once(
        self,
        provider: str,
        model: str,
        system: str,
        messages: list[dict],
        max_tokens: int,
        temperature: float,
        include_reasoning_effort: bool = True,
    ) -> tuple[str, str, int]:
        api_key = self._get_api_key(provider)
        keys_to_scrub = [self._get_api_key("groq"), self._get_api_key("gemini")]

        if provider == "groq":
            is_gpt_oss = "gpt-oss" in model.lower()
            if is_gpt_oss:
                floor = 2500 if max_tokens >= 1500 else MIN_REASONING_MAX_TOKENS
                effective_max = max(max_tokens, floor)
            else:
                effective_max = max_tokens
            payload: dict[str, object] = {
                "model": model,
                "messages": [{"role": "system", "content": system}, *messages],
                "max_tokens": effective_max,
                "temperature": temperature,
            }
            if is_gpt_oss and include_reasoning_effort:
                payload["reasoning_effort"] = "low"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }
            url = GROQ_API_URL
        else:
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

        req_path = urlparse(url).path
        link_label = f"{provider}/{model}"

        try:
            response = self._client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": None, "category": "timeout", "reason": f"{link_label}: timeout"}
            )
            raise LLMError(f"{link_label}: timeout") from exc
        except httpx.RequestError as exc:
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": None, "category": "network error", "reason": f"{link_label}: network error"}
            )
            raise LLMError(f"{link_label}: network error") from exc

        status = response.status_code

        # If Groq rejects reasoning_effort with HTTP 400, retry once without it
        if (
            provider == "groq"
            and status == 400
            and include_reasoning_effort
            and "gpt-oss" in model.lower()
        ):
            return self._send_once(
                provider,
                model,
                system,
                messages,
                max_tokens,
                temperature,
                include_reasoning_effort=False,
            )

        if status == 429:
            reason = f"{link_label}: rate limited (429)"
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": 429, "category": "rate limited 429", "reason": reason}
            )
            err = LLMRateLimitError(reason)
            err.retry_after = response.headers.get("Retry-After")  # type: ignore[attr-defined]
            raise err

        if status >= 500:
            reason = f"{link_label}: server error ({status})"
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": status, "category": "server error 5xx", "reason": reason}
            )
            err = LLMError(reason)
            err.retryable = True  # type: ignore[attr-defined]
            raise err

        if status in (401, 403):
            reason = f"{link_label}: key rejected ({status})"
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": status, "category": "key rejected 401/403", "reason": reason}
            )
            raise LLMError(reason)

        if status == 404:
            detail = _extract_provider_message(response, keys_to_scrub)
            reason = f"{link_label}: model not found (404)" + (f": {detail}" if detail else "")
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": 404, "category": "model not found 404", "reason": reason}
            )
            raise LLMError(reason)

        if response.is_error:
            detail = _extract_provider_message(response, keys_to_scrub)
            reason = f"{link_label}: HTTP {status}" + (f": {detail}" if detail else "")
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": status, "category": "bad reply", "reason": reason}
            )
            raise LLMError(reason)

        try:
            data = response.json()
            if provider == "groq":
                content = data["choices"][0]["message"]["content"]
            else:
                content = data["candidates"][0]["content"]["parts"][0]["text"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            reason = f"{link_label}: bad reply"
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": status, "category": "bad reply", "reason": reason}
            )
            raise LLMError(reason) from exc

        if not isinstance(content, str) or not content.strip():
            reason = f"{link_label}: empty reply"
            self.last_trace.append(
                {"provider": provider, "model": model, "path": req_path, "status": status, "category": "empty reply", "reason": reason}
            )
            err = LLMError(reason)
            err.empty_reply = True  # type: ignore[attr-defined]
            raise err

        self.last_trace.append(
            {"provider": provider, "model": model, "path": req_path, "status": status, "category": "ok", "reason": "ok"}
        )
        return content, req_path, status

    def _call_link_with_retry(
        self,
        provider: str,
        model: str,
        system: str,
        messages: list[dict],
        max_tokens: int,
        temperature: float,
        waited_so_far: float,
    ) -> tuple[str, float]:
        waited = waited_so_far
        last_exc: LLMError | None = None
        retried_empty = False

        for attempt in range(MAX_ATTEMPTS):
            try:
                content, _, _ = self._send_once(
                    provider, model, system, messages, max_tokens, temperature
                )
                return content, waited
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
                if getattr(exc, "empty_reply", False) and not retried_empty:
                    retried_empty = True
                    delay = 1.0
                elif getattr(exc, "retryable", False):
                    delay = BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)]
                else:
                    raise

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
        chain = self._build_chain()

        if self.calls_used >= self.max_calls:
            raise LLMBudgetExceeded("LLM call budget exceeded.")

        self.calls_used += 1
        self.last_trace = []
        self.last_error = None
        waited = 0.0
        reasons: list[str] = []
        all_rate_limited = True

        for provider, model in chain:
            try:
                content, waited = self._call_link_with_retry(
                    provider, model, system, messages, max_tokens, temperature, waited
                )
                return content
            except LLMRateLimitError as exc:
                reasons.append(str(exc))
            except LLMError as exc:
                all_rate_limited = False
                reasons.append(str(exc))

        combined = "; ".join(reasons)
        self.last_error = combined
        if all_rate_limited:
            raise LLMRateLimitError(combined)
        raise LLMError(combined)
