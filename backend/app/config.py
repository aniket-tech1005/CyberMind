from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded strictly from environment variables / .env."""

    APP_NAME: str = "CYBERMIND"
    APP_ENV: str = "development"
    MONGO_URI: str = "mongodb://localhost:27017"
    MONGO_DB: str = "cybermind"

    JWT_SECRET: str = "change-me-in-production-use-32-plus-char-secret"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 120

    GEMINI_API_KEY: str = ""
    THREAT_INTEL_API_KEY: str = ""
    DEMO_MODE: bool = True

    RATE_LIMIT_PER_MINUTE: int = 120
    MAX_UPLOAD_MB: int = 5
    CHROMA_DIR: str = "./chroma_data"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def is_demo_mode(self) -> bool:
        return self.DEMO_MODE or not bool(self.GEMINI_API_KEY.strip())

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache()
def get_settings() -> Settings:
    return Settings()
