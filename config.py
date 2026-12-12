import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Settings:
    base_url: str
    model: str
    api_key: str
    target_dir: Path
    max_steps: int
    timeout: float


def load_settings() -> Settings:
    load_dotenv(ROOT / ".env")

    missing = [k for k in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY") if not os.getenv(k)]
    if missing:
        raise SystemExit(f"Missing in .env: {', '.join(missing)} (see .env.example)")

    target = (ROOT / os.getenv("TARGET_DIR", "testproject")).resolve()
    if not target.is_dir():
        raise SystemExit(f"TARGET_DIR is not a directory: {target}")

    return Settings(
        base_url=os.environ["LLM_BASE_URL"],
        model=os.environ["LLM_MODEL"],
        api_key=os.environ["LLM_API_KEY"],
        target_dir=target,
        max_steps=int(os.getenv("MAX_STEPS", "15")),
        timeout=float(os.getenv("LLM_TIMEOUT", "180")),
    )
