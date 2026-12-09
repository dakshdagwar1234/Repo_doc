import httpx
import pytest

from app import llm
from app.llm import (
    LLMBudgetExceeded,
    LLMClient,
    LLMError,
    LLMNotConfigured,
    LLMRateLimitError,
    parse_json_reply,
)


def test_llm_success_groq_and_gemini(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_fake_key_12345")
    monkeypatch.setenv("GEMINI_API_KEY", "gem_fake_key_67890")

    def groq_handler(request):
        assert request.headers["authorization"] == "Bearer gsk_fake_key_12345"
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"action": "report"}'}}]},
        )

    client = LLMClient(provider="groq", max_calls=5, transport=httpx.MockTransport(groq_handler))
    out = client.complete("sys", [{"role": "user", "content": "hi"}])
    assert out == '{"action": "report"}'
    assert client.calls_used == 1
    assert client.calls_left == 4

    def gemini_handler(request):
        assert request.headers["x-goog-api-key"] == "gem_fake_key_67890"
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
        )

    g_client = LLMClient(
        provider="gemini", max_calls=2, transport=httpx.MockTransport(gemini_handler)
    )
    assert g_client.complete("sys", [{"role": "user", "content": "hi"}]) == "ok"


def test_llm_429_retry_then_success(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_fake_key_12345")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(llm, "_sleep", lambda s: None)

    attempts = {"n": 0}

    def handler(request):
        attempts["n"] += 1
        if attempts["n"] < 3:
            return httpx.Response(429, headers={"Retry-After": "1"})
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "recovered"}}]}
        )

    client = LLMClient(provider="groq", transport=httpx.MockTransport(handler))
    assert client.complete("sys", [{"role": "user", "content": "hi"}]) == "recovered"
    assert attempts["n"] == 3
    assert client.calls_used == 1


def test_llm_429_exhausted_then_fallback(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_secret_do_not_leak")
    monkeypatch.setenv("GEMINI_API_KEY", "gem_secret_do_not_leak")
    monkeypatch.setattr(llm, "_sleep", lambda s: None)

    def handler(request):
        if request.url.host == "api.groq.com":
            return httpx.Response(429)
        return httpx.Response(
            200, json={"candidates": [{"content": {"parts": [{"text": "from-gemini"}]}}]}
        )

    client = LLMClient(provider="groq", transport=httpx.MockTransport(handler))
    assert client.complete("sys", [{"role": "user", "content": "hi"}]) == "from-gemini"


def test_llm_missing_key_budget_and_no_key_leak(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    client = LLMClient(provider="groq", max_calls=1)
    with pytest.raises(LLMNotConfigured):
        client.complete("sys", [{"role": "user", "content": "hi"}])

    monkeypatch.setenv("GROQ_API_KEY", "gsk_super_secret_key_999")
    ok_transport = httpx.MockTransport(
        lambda r: httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
    )
    budget_client = LLMClient(provider="groq", max_calls=1, transport=ok_transport)
    assert budget_client.complete("sys", [{"role": "user", "content": "hi"}]) == "ok"
    with pytest.raises(LLMBudgetExceeded):
        budget_client.complete("sys", [{"role": "user", "content": "hi"}])

    monkeypatch.setattr(llm, "_sleep", lambda s: None)
    err_transport = httpx.MockTransport(lambda r: httpx.Response(429))
    err_client = LLMClient(provider="groq", max_calls=5, transport=err_transport)
    with pytest.raises(LLMRateLimitError) as exc_info:
        err_client.complete("sys", [{"role": "user", "content": "hi"}])
    assert "gsk_super_secret_key_999" not in str(exc_info.value)


def test_parse_json_reply_variants():
    assert parse_json_reply('{"action": "list_files"}') == {"action": "list_files"}
    assert parse_json_reply('```json\n{"action": "report", "findings": []}\n```') == {
        "action": "report",
        "findings": [],
    }
    assert parse_json_reply('Sure! Here is the JSON:\n{"ok": true}\nHope that helps!') == {
        "ok": True
    }
    with pytest.raises(ValueError):
        parse_json_reply("no json here at all")
    with pytest.raises(ValueError):
        parse_json_reply("{broken json")
