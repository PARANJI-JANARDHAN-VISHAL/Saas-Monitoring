from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "SaaS Security Monitor"
    API_V1_STR: str = "/api"
    APP_ENV: str = "development"

    MONGODB_URI: str = "mongodb://localhost:27017"
    MONGO_DB_NAME: str = "saas_monitor"

    # Initial administrator bootstrap
    ADMIN_EMAIL: str = "admin@admin.com"
    ADMIN_USER_ID: str = "admin"
    ADMIN_PASSWORD: str = "admin123"
    # Credential re-synchronisation is opt-in. Leaving this disabled prevents a
    # restart or redeploy from overwriting an administrator's temporary password.
    AUTO_SYNC_ADMIN_CREDENTIALS: bool = False

    # Comma separated list of allowed browser origins.
    FRONTEND_URL: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Authentication. JWT_SECRET_KEY must be supplied in production.
    JWT_SECRET_KEY: str = ""
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: Literal["lax", "none", "strict"] = "lax"

    # Server-to-server SaaS proxy ingestion credential. Never ships to browsers.
    INGESTION_API_KEY: str = ""

    # Google Drive: set GOOGLE_APPLICATION_CREDENTIALS to a mounted Render
    # secret-file path and GOOGLE_DRIVE_FOLDER_ID to the approved shared folder.
    GOOGLE_APPLICATION_CREDENTIALS: str = ""
    GOOGLE_DRIVE_FOLDER_ID: str = ""
    GOOGLE_DRIVE_FOLDER_MONITOR_ENABLED: bool = True
    GOOGLE_DRIVE_FOLDER_MONITOR_INTERVAL_SECONDS: int = 300

    # Separate user-authorized Google Drive activity collector. The account
    # email is only an OAuth allowlist guard; stable storage keys use OIDC sub.
    GOOGLE_DRIVE_OAUTH_CLIENT_ID: str = ""
    GOOGLE_DRIVE_OAUTH_CLIENT_SECRET: str = ""
    GOOGLE_DRIVE_OAUTH_REDIRECT_URI: str = ""
    GOOGLE_DRIVE_OAUTH_ACCOUNT_EMAIL: str = ""
    GOOGLE_DRIVE_WEBHOOK_URL: str = ""
    GOOGLE_DRIVE_ACTIVITY_ENABLED: bool = False
    GOOGLE_DRIVE_ACTIVITY_INTERVAL_SECONDS: int = 300

    # Microsoft OneDrive / SharePoint (Microsoft Graph API integration)
    # Supports delegated OAuth 2.0 (personal Microsoft accounts via 'common'/'consumers')
    # and app-only Client Credentials (Entra ID organization tenants with Files.Read.All).
    ONEDRIVE_AUTH_MODE: str = "auto"
    ONEDRIVE_AUTHORITY: str = "common"
    ONEDRIVE_TENANT_ID: str = ""
    ONEDRIVE_CLIENT_ID: str = ""
    ONEDRIVE_CLIENT_SECRET: str = ""
    ONEDRIVE_REDIRECT_URI: str = "http://localhost:5173/api/files/onedrive/oauth/callback"
    ONEDRIVE_SCOPES: str = "Files.Read offline_access User.Read"
    ONEDRIVE_DRIVE_ID: str = ""
    ONEDRIVE_SITE_ID: str = ""
    GRAPH_DELTA_SYNC_ENABLED: bool = True
    GRAPH_DELTA_SYNC_INTERVAL_SECONDS: int = 300
    # Optional Graph change notifications. Delta polling remains the fallback.
    GRAPH_WEBHOOK_URL: str = ""
    GRAPH_WEBHOOK_ENABLED: bool = False

    # PII engine selection: auto | presidio | regex
    PII_ENGINE: str = "auto"
    PII_MAX_TEXT_LENGTH: int = 100000
    # Large cloud documents are analyzed in bounded chunks. This caps expanded
    # text size before analysis to avoid unbounded memory use from office files.
    PII_MAX_FILE_TEXT_LENGTH: int = 2000000

    # Vector metadata database (Pinecone integration with persistent local fallback)
    PINECONE_API_KEY: str = ""
    PINECONE_INDEX: str = "saas-metadata-index"
    PINECONE_CLOUD: str = "aws"
    PINECONE_REGION: str = "us-east-1"
    PINECONE_NAMESPACE: str = "saas-metadata"
    PINECONE_AUTO_CREATE_INDEX: bool = True
    LOCAL_VECTOR_STORE_PATH: str = "data/vector_store.json"

    # Local OCR upload limits. Tesseract and Python OCR packages are optional.
    TESSERACT_CMD: str = ""
    OCR_MAX_FILE_BYTES: int = 10485760
    OCR_MAX_PAGES: int = 10

    # Agent liveness / risk pipeline
    AGENT_HEARTBEAT_STALE_SECONDS: int = 180
    AUTO_RISK_ENABLED: bool = True

    # External Integrations (Slack notifications, inbound Slack Events API & Jira incident tracking)
    SLACK_WEBHOOK_URL: str = ""
    SLACK_SIGNING_SECRET: str = ""
    # Optional bot token with users:read for provider-reported actor names.
    SLACK_BOT_TOKEN: str = ""
    # Opt in to public-channel message activity metadata. Message content is discarded.
    SLACK_PUBLIC_MESSAGE_METADATA_ENABLED: bool = False
    SLACK_WEBHOOK_TOLERANCE_SECONDS: int = 300
    JIRA_BASE_URL: str = ""
    JIRA_EMAIL: str = ""
    JIRA_API_TOKEN: str = ""
    JIRA_PROJECT_KEY: str = "SEC"
    JIRA_ISSUE_TYPE: str = "Incident"
    JIRA_API_URL: str = ""
    JIRA_AUTH_TOKEN: str = ""
    JIRA_WEBHOOK_SECRET: str = ""
    JIRA_WEBHOOK_TOLERANCE_SECONDS: int = 300

    # Email / Password Reset Service (optional)
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = "security@saas-security-monitor.com"

    # Data retention (days). 0 disables automatic deletion.
    EVENT_RETENTION_DAYS: int = 90
    AUDIT_RETENTION_DAYS: int = 365

    model_config = SettingsConfigDict(
        env_file=("../.env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
