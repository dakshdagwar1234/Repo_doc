import os
import sys

from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.llm import LLMClient  # noqa: E402


def main() -> None:
    load_dotenv()
    client = LLMClient()
    reply = client.complete(
        system="You are a helpful assistant.",
        messages=[{"role": "user", "content": "Reply with the word ok"}],
        max_tokens=20,
        temperature=0.0,
    )
    print(f"Provider: {client.provider}")
    print(f"Reply: {reply.strip()}")


if __name__ == "__main__":
    main()
