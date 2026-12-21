
import os

from dotenv import load_dotenv

load_dotenv()


class Settings:

    def __init__(self):
        self.app_name = os.getenv(
            "APP_NAME",
            "Argus API"
        )

        self.version = os.getenv(
            "APP_VERSION",
            "0.1.0"
        )

        self.environment = os.getenv(
            "ENVIRONMENT",
            "development"
        ).strip().lower()

        self.debug = os.getenv(
            "DEBUG",
            "false"
        ).strip().lower() in ("true", "1", "yes", "on")

        self.api_key = os.getenv(
            "API_KEY",
            ""
        ).strip()

        self.allowed_origins = [
            origin.strip()
            for origin in os.getenv(
                "CORS_ORIGINS",
                "http://localhost:5173"
            ).split(",")
            if origin.strip()
        ]


settings = Settings()
