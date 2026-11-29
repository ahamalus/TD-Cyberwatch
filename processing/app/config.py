"""Processing service configuration (12-factor: everything from environment)."""
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MS_", env_file=".env", extra="ignore")

    # Shared storage root. Laravel and this service mount the same volume.
    # Every input/output path in a request is resolved *inside* this root.
    storage_root: Path = Path("/var/lib/metastudio/storage")
    # Shared secret used to authenticate the Laravel application (HMAC-SHA256).
    internal_token: str = "change-me"
    # Hard limits
    max_input_bytes: int = 512 * 1024 * 1024
    max_image_pixels: int = 100_000_000  # decompression-bomb guard
    max_pdf_pages: int = 3000
    subprocess_timeout: int = 300
    subprocess_memory_mb: int = 2048
    # AI provider configuration (never exposed to the browser)
    ai_provider: str = "none"  # none | anthropic | openai_compatible
    ai_api_key: str = ""
    ai_model: str = ""
    ai_base_url: str = ""
    ai_max_input_chars: int = 400_000
    # PEM bundle of CAs trusted for digital-signature validation (default: system bundle)
    trust_roots_pem: str = "/etc/ssl/certs/ca-certificates.crt"


@lru_cache
def get_settings() -> Settings:
    return Settings()
