from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL


class Settings(BaseSettings):
    """Application settings, loaded from environment variables / .env."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    log_level: str = "INFO"

    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_db: str = "revokrag"
    postgres_user: str = "revokrag"
    # Required: no default, so a missing password fails fast at startup.
    postgres_password: SecretStr

    db_connect_timeout_s: int = 3
    frontend_origin: str = "http://localhost:3000"
    revokrag_reader_token: SecretStr | None = None
    revokrag_operator_token: SecretStr | None = None
    # Wall-clock limit for one probe audit (setup, probing, outage check).
    # Cleanup still runs after the limit is reached.
    revokrag_max_run_seconds: float = 900.0
    # Optional separate login for the independent permission oracle. When both
    # are set, ground-truth reads use their own engine and a role that can only
    # SELECT (see scripts/create_oracle_role.sql). When unset, the oracle shares
    # the application login and /health reports that it is not role-separated.
    oracle_postgres_user: str | None = None
    oracle_postgres_password: SecretStr | None = None

    @property
    def database_url(self) -> URL:
        # URL.create escapes special characters in the password safely.
        return URL.create(
            "postgresql+psycopg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    @property
    def oracle_database_url(self) -> URL | None:
        if not self.oracle_postgres_user or not self.oracle_postgres_password:
            return None
        return URL.create(
            "postgresql+psycopg",
            username=self.oracle_postgres_user,
            password=self.oracle_postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
