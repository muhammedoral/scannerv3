from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://scanner:local-dev-only@localhost:5432/scanner"
    redis_url: str = "redis://localhost:6379/0"
    frontend_origin: str = "http://localhost:5173"
    allowed_targets: str = ""
    default_target_scheme: str = "https"
    passive_check_timeout_seconds: float = 10.0
    lab_mode_enabled: bool = False
    domain_verification_required: bool = True
    rate_limits_enabled: bool = False
    daily_scan_limit: int = 1000
    lab_zap_api_url: str = "http://zap:8080"
    lab_zap_api_key: str = "local-lab-only"
    lab_zap_timeout_seconds: int = 600
    llm_provider: str = "gemini"
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_api_key: SecretStr | None = None
    admin_access_key: SecretStr | None = None

    # Gönderici SMTP ayarları (alıcı adres her taramada kullanıcıdan zorunlu alınır)
    smtp_enabled: bool = False
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: SecretStr | None = None
    smtp_from_email: str = ""


settings = Settings()