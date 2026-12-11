"""Application configuration via environment variables."""
import os


class Settings:
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./cybersentinel.db")
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    ABUSEIPDB_KEY: str = os.getenv("ABUSEIPDB_KEY", "")
    OTX_KEY: str = os.getenv("OTX_KEY", "")
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "mock")  # mock | anthropic | openai
    DETECTION_THRESHOLD: float = float(os.getenv("DETECTION_THRESHOLD", "0.5"))
    ANOMALY_CONTAMINATION: float = float(os.getenv("ANOMALY_CONTAMINATION", "0.03"))
    CORRELATION_TIME_WINDOW: int = int(os.getenv("CORRELATION_TIME_WINDOW", "3600"))
    TRIAGE_FEEDBACK_WEIGHT: float = float(os.getenv("TRIAGE_FEEDBACK_WEIGHT", "0.1"))
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))
    CORS_ORIGINS: list = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")

    @property
    def llm_provider(self) -> str:
        if self.LLM_PROVIDER != "mock":
            return self.LLM_PROVIDER
        if self.ANTHROPIC_API_KEY:
            return "anthropic"
        if self.OPENAI_API_KEY:
            return "openai"
        return "mock"


settings = Settings()
