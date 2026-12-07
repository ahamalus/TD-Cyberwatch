"""Application configuration.

All configuration is environment-driven (prefix ``CW_``). Secrets are never
given usable defaults: a production start-up with missing or development
values is refused by :func:`Settings.validate_for_runtime`.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["development", "test", "demo", "staging", "production"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CW_", env_file=".env", extra="ignore")

    product_name: str = "TrustData CyberWatch"
    company_name: str = "Trust Data Compliance Ltd"

    environment: Environment = "development"
    debug: bool = False

    database_url: str = "postgresql+psycopg://cyberwatch:devpassword@localhost:5432/cyberwatch"
    redis_url: str = "redis://localhost:6379/0"

    # Base64-encoded 32-byte keys, as "key_id:base64key" entries separated by
    # commas. The first entry encrypts new secrets; all entries decrypt.
    credential_keys: SecretStr = SecretStr("")

    # Browser session settings
    session_ttl_minutes: int = 60 * 8
    session_idle_minutes: int = 60
    cookie_secure: bool = True
    cookie_domain: str | None = None
    cors_origins: list[str] = Field(default_factory=list)
    public_base_url: str = "http://localhost:5173"

    # Platform-admin MFA is mandatory outside development/test.
    require_platform_mfa: bool = True

    # Rate limits (requests per window per client key)
    auth_rate_limit: int = 10
    auth_rate_window_seconds: int = 60

    # Outbound network policy (SSRF protection). CIDRs listed here are
    # permitted even when private; intended ONLY for development and tests.
    outbound_allow_cidrs: list[str] = Field(default_factory=list)
    allowed_sftp_ports: list[int] = Field(default_factory=lambda: [22, 2222])
    allowed_cpanel_ports: list[int] = Field(default_factory=lambda: [2083])
    allowed_whm_ports: list[int] = Field(default_factory=lambda: [2087])
    allowed_http_ports: list[int] = Field(default_factory=lambda: [80, 443, 8080, 8443])

    # Scan limits (defaults; plans and website config may lower them)
    scan_max_file_bytes: int = 25 * 1024 * 1024
    scan_max_total_bytes: int = 2 * 1024 * 1024 * 1024
    # Generous: a scan that reaches this stops early and misses everything walked after it.
    scan_max_files: int = 500_000
    scan_max_seconds: int = 60 * 60
    scan_max_depth: int = 40
    connect_timeout_seconds: float = 15.0
    io_timeout_seconds: float = 60.0
    http_check_timeout_seconds: float = 15.0
    availability_retry_seconds: float = 20.0  # wait before confirming a failed check (negative: no retry)

    # Jobs
    job_max_attempts: int = 3
    job_stale_after_seconds: int = 60 * 20
    tenant_max_concurrent_jobs: int = 2
    # File scans running at once against one hosting server (by hostname), across all customers.
    host_max_concurrent_scans: int = 2
    worker_heartbeat_seconds: int = 20

    # Malware scanning of retrieved file contents (ClamAV daemon + bundled YARA rules).
    # clamav_host empty = ClamAV not configured: files are reported "not scanned", never "clean".
    clamav_host: str | None = None
    clamav_port: int = 3310
    clamav_timeout_seconds: float = 30.0
    malware_max_file_bytes: int = 10 * 1024 * 1024
    malware_rescan_days: int = 7

    # File scans: files with the same size and modification time as the last scan keep their hash and
    # verdict; every full_content_check_days all content is downloaded again (catches forged timestamps).
    full_content_check_days: int = 7
    # Concurrent file downloads for connectors with one request per file (cPanel UAPI).
    cpanel_parallel_reads: int = 4

    # Compare WordPress core and wordpress.org plugin files with the official published checksums
    # (outbound HTTPS to api.wordpress.org and downloads.wordpress.org; lists are cached per release).
    vendor_checksums_enabled: bool = True
    wordpress_api_base: str = "https://api.wordpress.org"
    wordpress_downloads_base: str = "https://downloads.wordpress.org"
    # Official file sources for remediation (raw files from the release tags; always checksum-verified).
    wordpress_core_svn_base: str = "https://core.svn.wordpress.org"
    wordpress_plugins_svn_base: str = "https://plugins.svn.wordpress.org"
    # Controlled remediation (services/remediation_ops.py). Backup evidence older than this does not authorise a
    # destructive change; an approval lapses after the TTL and must be given again.
    remediation_backup_max_age_hours: int = 48
    remediation_approval_ttl_hours: int = 168
    # Package and archive limits for component updates and rollback archives.
    remediation_max_package_bytes: int = 64 * 1024 * 1024
    remediation_max_unpacked_bytes: int = 256 * 1024 * 1024
    remediation_max_files: int = 10000
    remediation_max_archive_bytes: int = 256 * 1024 * 1024
    # Vulnerability intelligence (app/vulnintel): daily refresh of the sources below and classification of every
    # detected component. Off: no outbound calls; components are classified from cached data only.
    vuln_intel_enabled: bool = True
    # Wordfence Intelligence (free API key) for known plugin/theme/core vulnerabilities. Without it CyberWatch
    # reports "vulnerability information unavailable", never "not vulnerable".
    wordfence_api_key: str = ""
    # Wordfence Intelligence API v3 (v1/v2 were removed and answer HTTP 410). The old CW_WORDFENCE_FEED_URL setting
    # is no longer read. Feed: production (descriptions, CVSS, CWE, remediation) or scanner (detection data only).
    wordfence_api_base: str = "https://www.wordfence.com/api/intelligence/v3"
    wordfence_feed: str = "production"
    # Reuse the cached feed if the last successful download is younger than this (the daily sync always downloads).
    wordfence_cache_hours: int = 20
    wordfence_retries: int = 3
    # Hard per-key request budget shared by every process (Wordfence warns, then suspends, keys that exceed ~1 feed
    # download per 30 minutes). 0 disables the budget (tests only).
    wordfence_min_interval_minutes: int = 35
    # A feed downloaded by a key test is imported by the worker if it is younger than this.
    wordfence_handoff_max_minutes: int = 360
    wordfence_max_feed_mb: int = 400
    # Cached vulnerability data older than this is treated as unavailable (the daily refresh keeps it fresh).
    vuln_intel_max_age_hours: int = 72
    # NVD CVE API 2.0 for CVSS and CISA KEV enrichment (optional key: higher rate limit).
    nvd_api_key: str = ""
    nvd_api_base: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_max_lookups_per_run: int = 60

    # Off-server copies of the audit-trail anchor (JSON list, e.g. '["audit@yourcompany.com"]'). Use a mailbox
    # that server administrators cannot alter. Nightly backups also store anchors (see services/audit_anchor.py).
    audit_anchor_emails: list[str] = Field(default_factory=list)
    # Platform self-monitoring (services/platform_alerts.py): extra recipients besides staff with health access,
    # and a switch for the in-API watchdog (it only runs in staging/production).
    platform_alert_emails: list[str] = Field(default_factory=list)
    # Shared inbox told about new service-desk requests (besides staff with the service-desk role).
    support_emails: list[str] = Field(default_factory=list)
    platform_alerts_enabled: bool = True

    # Personal-data retention (NDPA storage limitation): sign-in history and ended sessions.
    login_history_days: int = 365
    ended_session_days: int = 30

    # Notifications
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_starttls: bool = True
    email_from: str = "CyberWatch <no-reply@example.invalid>"

    whatsapp_api_base: str = "https://graph.facebook.com"
    whatsapp_api_version: str = "v21.0"
    whatsapp_phone_number_id: str | None = None
    whatsapp_access_token: SecretStr | None = None
    # Webhook (delivery receipts, STOP opt-outs): the Meta app secret signs requests; the verify token is a
    # random string you choose and enter in the Meta developer console.
    whatsapp_app_secret: SecretStr | None = None
    whatsapp_verify_token: SecretStr | None = None
    # Deployed commit, set by deploy/scripts/update.sh (shown in health output; used to choose a rollback point).
    git_commit: str = "unknown"
    # Telegram alerts (app/services/telegram.py): bot from @BotFather; webhook secret is any long random string.
    telegram_bot_token: SecretStr | None = None
    telegram_bot_username: str | None = None
    telegram_webhook_secret: SecretStr | None = None
    telegram_api_base: str = "https://api.telegram.org"

    # Billing (Paystack)
    paystack_secret_key: SecretStr | None = None
    paystack_base_url: str = "https://api.paystack.co"
    trial_days: int = 14
    grace_period_days: int = 7

    # Protected local object storage for reports and large evidence objects.
    storage_dir: str = "var/storage"
    # Vulnerability feed handoff between the API ("Save and test") and the checks worker (shared volume).
    intel_dir: str = "var/intel"

    # Bootstrap administrator (only consumed by the bootstrap CLI command)
    bootstrap_admin_email: str | None = None

    @field_validator("cookie_domain", "smtp_host", "smtp_username", "whatsapp_phone_number_id", "clamav_host",
                     "telegram_bot_username", mode="before")
    @classmethod
    def _blank_to_none(cls, v: object) -> object:
        return None if isinstance(v, str) and not v.strip() else v

    @field_validator("smtp_password", "whatsapp_access_token", "whatsapp_app_secret", "whatsapp_verify_token",
                     "paystack_secret_key", "telegram_bot_token", "telegram_webhook_secret", mode="before")
    @classmethod
    def _blank_secret_to_none(cls, v: object) -> object:
        return None if isinstance(v, str) and not v.strip() else v

    @field_validator("outbound_allow_cidrs")
    @classmethod
    def _valid_cidrs(cls, v: list[str]) -> list[str]:
        for cidr in v:
            ipaddress.ip_network(cidr, strict=False)
        return v

    @property
    def is_production_like(self) -> bool:
        return self.environment in ("staging", "production")

    @property
    def is_synthetic_data_allowed(self) -> bool:
        return self.environment in ("development", "test", "demo")

    def validate_for_runtime(self) -> list[str]:
        """Return a list of fatal configuration problems for this environment."""
        problems: list[str] = []
        if not self.credential_keys.get_secret_value():
            problems.append("CW_CREDENTIAL_KEYS is not set; credentials cannot be stored.")
        if self.is_production_like:
            if self.debug:
                problems.append("Debug mode must be disabled in staging/production.")
            if "devpassword" in self.database_url:
                problems.append("Development database credentials configured in production.")
            if not self.cookie_secure:
                problems.append("CW_COOKIE_SECURE must be true in staging/production.")
            if self.outbound_allow_cidrs:
                problems.append("CW_OUTBOUND_ALLOW_CIDRS must be empty in staging/production.")
            if not self.require_platform_mfa:
                problems.append("Platform administrator MFA cannot be disabled in production.")
        return problems


@lru_cache
def get_settings() -> Settings:
    return Settings()
