import os
import sys

from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.llm import LLMClient, LLMError  # noqa: E402


def main() -> None:
    load_dotenv(override=True)
    client = LLMClient()
    model_env = "GROQ_MODEL" if client.provider == "groq" else "GEMINI_MODEL"
    loaded_model = os.getenv(model_env, "")

    try:
        reply = client.complete(
            system="You are a helpful assistant.",
            messages=[{"role": "user", "content": "Reply with the word ok"}],
            max_tokens=20,
            temperature=0.0,
        )
    except LLMError as exc:
        print(f"Provider: {client.provider}")
        print(f"Model: {loaded_model!r}")
        for entry in client.last_trace:
            print(f"Failed link [{entry['category']}]: {entry['reason']} (path={entry['path']})")
        if not client.last_trace:
            print(f"Error: {exc}")
        sys.exit(1)

    last = client.last_trace[-1] if client.last_trace else {}
    print(f"Provider: {last.get('provider', client.provider)}")
    print(f"Model: {last.get('model', loaded_model)!r}")
    print(f"Request path: {last.get('path', '')}")
    print(f"Reply ({len(reply)} chars): {reply.strip()}")

    if not reply.strip():
        sys.exit(1)


if __name__ == "__main__":
    main()
