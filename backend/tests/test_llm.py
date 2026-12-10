import json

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


def _set_default_env(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_fake_key_12345")
    monkeypatch.setenv("GEMINI_API_KEY", "gem_fake_key_67890")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setenv("GROQ_FALLBACK_MODEL", "openai/gpt-oss-20b")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_VERIFIED", "1")
    monkeypatch.delenv("GROQ_FALLBACK_MODEL_2", raising=False)


def test_llm_success_groq_and_gemini(monkeypatch):
    _set_default_env(monkeypatch)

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
    _set_default_env(monkeypatch)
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


def test_404_falls_back_to_groq_fallback_then_gemini(monkeypatch):
    _set_default_env(monkeypatch)
    seen_models = []

    def handler(request):
        if request.url.host == "api.groq.com":
            body = json.loads(request.content.decode())
            seen_models.append(("groq", body["model"]))
            return httpx.Response(404, json={"error": {"message": "model not found"}})
        seen_models.append(("gemini", request.url.path))
        return httpx.Response(
            200, json={"candidates": [{"content": {"parts": [{"text": "from-gemini"}]}}]}
        )

    client = LLMClient(provider="groq", transport=httpx.MockTransport(handler))
    assert client.complete("sys", [{"role": "user", "content": "hi"}]) == "from-gemini"
    assert seen_models == [
        ("groq", "openai/gpt-oss-120b"),
        ("groq", "openai/gpt-oss-20b"),
        ("gemini", "/v1beta/models/gemini-2.5-flash:generateContent"),
    ]
    assert client.calls_used == 1


def test_empty_reply_401_and_timeout_trigger_fallback(monkeypatch):
    _set_default_env(monkeypatch)

    # Empty reply on primary triggers fallback model
    def empty_then_ok(request):
        body = json.loads(request.content.decode())
        if body["model"] == "openai/gpt-oss-120b":
            return httpx.Response(200, json={"choices": [{"message": {"content": "   "}}]})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok-20b"}}]})

    c1 = LLMClient(provider="groq", transport=httpx.MockTransport(empty_then_ok))
    assert c1.complete("sys", [{"role": "user", "content": "hi"}]) == "ok-20b"

    # 401 on Groq triggers fallback to Gemini
    def auth_fail_then_gemini(request):
        if request.url.host == "api.groq.com":
            return httpx.Response(401)
        return httpx.Response(
            200, json={"candidates": [{"content": {"parts": [{"text": "ok-gemini"}]}}]}
        )

    c2 = LLMClient(provider="groq", transport=httpx.MockTransport(auth_fail_then_gemini))
    assert c2.complete("sys", [{"role": "user", "content": "hi"}]) == "ok-gemini"

    # Timeout on Groq triggers fallback to Gemini
    def timeout_then_gemini(request):
        if request.url.host == "api.groq.com":
            raise httpx.ReadTimeout("timed out")
        return httpx.Response(
            200, json={"candidates": [{"content": {"parts": [{"text": "ok-after-timeout"}]}}]}
        )

    c3 = LLMClient(provider="groq", transport=httpx.MockTransport(timeout_then_gemini))
    assert c3.complete("sys", [{"role": "user", "content": "hi"}]) == "ok-after-timeout"


def test_every_link_failing_lists_all_reasons_and_masks_keys(monkeypatch):
    _set_default_env(monkeypatch)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_super_secret_key_999")
    monkeypatch.setattr(llm, "_sleep", lambda s: None)

    def all_fail(request):
        if request.url.host == "api.groq.com":
            body = json.loads(request.content.decode())
            if body["model"] == "openai/gpt-oss-120b":
                return httpx.Response(429)
            return httpx.Response(
                404,
                json={"error": {"message": "bad key gsk_super_secret_key_999 and AKIAFAKEFAKEFAKE0000"}},
            )
        return httpx.Response(404, json={"error": {"message": "no longer available to new users"}})

    client = LLMClient(provider="groq", transport=httpx.MockTransport(all_fail))
    with pytest.raises(LLMError) as exc_info:
        client.complete("sys", [{"role": "user", "content": "hi"}])

    msg = str(exc_info.value)
    assert "groq/openai/gpt-oss-120b: rate limited (429)" in msg
    assert "groq/openai/gpt-oss-20b: model not found (404)" in msg
    assert "gemini/gemini-2.5-flash: model not found (404)" in msg
    assert "gsk_super_secret_key_999" not in msg
    assert "AKIAFAKEFAKEFAKE0000" not in msg


def test_missing_models_and_missing_keys_raise_not_configured(monkeypatch):
    _set_default_env(monkeypatch)

    monkeypatch.delenv("GROQ_MODEL", raising=False)
    c_groq = LLMClient(provider="groq")
    with pytest.raises(LLMNotConfigured, match="GROQ_MODEL is not set"):
        c_groq.complete("sys", [{"role": "user", "content": "hi"}])

    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    c_gem = LLMClient(provider="gemini")
    with pytest.raises(LLMNotConfigured, match="GEMINI_MODEL is not set"):
        c_gem.complete("sys", [{"role": "user", "content": "hi"}])

    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-120b")
    c_nokey = LLMClient(provider="groq")
    with pytest.raises(LLMNotConfigured):
        c_nokey.complete("sys", [{"role": "user", "content": "hi"}])


def test_gpt_oss_reasoning_floor_and_400_retry(monkeypatch):
    _set_default_env(monkeypatch)
    seen_payloads = []

    def handler(request):
        body = json.loads(request.content.decode())
        seen_payloads.append(body)
        if len(seen_payloads) == 1:
            return httpx.Response(400, json={"error": {"message": "reasoning_effort unsupported"}})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": "ok", "reasoning": "long internal chain"}}
                ]
            },
        )

    client = LLMClient(provider="groq", transport=httpx.MockTransport(handler))
    out = client.complete("sys", [{"role": "user", "content": "hi"}], max_tokens=20)
    assert out == "ok"
    assert seen_payloads[0]["max_tokens"] == 800
    assert seen_payloads[0]["reasoning_effort"] == "low"
    assert "reasoning_effort" not in seen_payloads[1]


def test_budget_exceeded_does_not_call_api_or_fallback(monkeypatch):
    _set_default_env(monkeypatch)
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    client = LLMClient(provider="groq", max_calls=1, transport=httpx.MockTransport(handler))
    assert client.complete("sys", [{"role": "user", "content": "hi"}]) == "ok"
    with pytest.raises(LLMBudgetExceeded):
        client.complete("sys", [{"role": "user", "content": "hi"}])
    assert calls["n"] == 1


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
