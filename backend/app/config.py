import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env")


class Settings:
    PROJECT_NAME = "ThreatScope"
    VERSION = "1.0.0"

    DATABASE_URL = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{BASE_DIR / 'threatscope.db'}"
    )

    URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "")

    REQUEST_TIMEOUT = 10
    MAX_REDIRECTS = 5
    MAX_RESPONSE_SIZE = 1_000_000


settings = Settings()