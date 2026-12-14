from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional in minimal test environments
    def load_dotenv(*_args: object, **_kwargs: object) -> bool:
        return False

WEEKDAY_MAP = {
    "mon": 0,
    "monday": 0,
    "tue": 1,
    "tuesday": 1,
    "wed": 2,
    "wednesday": 2,
    "thu": 3,
    "thursday": 3,
    "fri": 4,
    "friday": 4,
    "sat": 5,
    "saturday": 5,
    "sun": 6,
    "sunday": 6,
}


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _check_range(name: str, value: float, minimum: float | None, maximum: float | None) -> float:
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be at least {minimum:g}, got {value:g}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be at most {maximum:g}, got {value:g}")
    return value


def _env_int(
    name: str,
    default: int,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return int(_check_range(name, default, minimum, maximum))
    try:
        value = int(raw.strip())
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw.strip()!r}") from None
    return int(_check_range(name, value, minimum, maximum))


def _env_float(
    name: str,
    default: float,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return _check_range(name, default, minimum, maximum)
    try:
        value = float(raw.strip())
    except ValueError:
        raise ValueError(f"{name} must be a number, got {raw.strip()!r}") from None
    return _check_range(name, value, minimum, maximum)


def _parse_weekday(raw: str | None, default: int = 6) -> int:
    if not raw or not raw.strip():
        return default
    key = raw.strip().lower()
    if key in WEEKDAY_MAP:
        return WEEKDAY_MAP[key]
    if key.isdigit() and 0 <= int(key) <= 6:
        return int(key)
    raise ValueError(f"Invalid WEEKLY_SUMMARY_DAY value: {raw!r}")


@dataclass(slots=True)
class WatchdogConfig:
    # OCI credentials
    oci_user_ocid: str = ""
    oci_tenancy_ocid: str = ""
    oci_fingerprint: str = ""
    oci_region: str = ""
    oci_private_key: str = ""
    oci_private_key_b64: str = ""
    oci_key_passphrase: str = ""
    oci_config_file: str = ""
    oci_config_profile: str = "DEFAULT"
    oci_compartment_ocids: list[str] = field(default_factory=list)
    oci_identity_domain_url: str = ""
    oci_console_username: str = ""

    # Telegram
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""

    # Compute idle rule (7-day rule)
    idle_lookback_days: int = 7
    idle_cpu_p95_threshold: float = 20.0
    idle_memory_threshold: float = 20.0
    idle_network_threshold: float = 20.0
    idle_early_warn_days: int = 4

    # Abandoned account rule (30-day rule)
    account_idle_limit_days: int = 30
    account_warn_days: int = 21

    # Notifications & schedule
    notify_mode: str = "alerts_and_weekly"  # alerts_and_weekly | alerts_only | daily
    weekly_summary_day: int = 6  # Sunday (0=Mon .. 6=Sun)
    weekly_summary_hour_utc: int = 9
    weekly_summary_window_hours: int = 6
    alert_cooldown_hours: int = 24
    state_file: Path = Path("state.json")

    # HTTP server / Render
    port: int = 8000
    cron_secret: str = ""
    scheduler_enabled: bool = False
    check_interval_hours: int = 12

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "WatchdogConfig":
        if env_file:
            load_dotenv(env_file)
        else:
            load_dotenv()

        compartments_raw = os.getenv("OCI_COMPARTMENT_OCIDS", "").strip()
        compartments = [c.strip() for c in compartments_raw.split(",") if c.strip()]

        notify_mode = os.getenv("NOTIFY_MODE", "alerts_and_weekly").strip().lower()
        if notify_mode not in {"alerts_and_weekly", "alerts_only", "daily"}:
            raise ValueError(
                f"NOTIFY_MODE must be alerts_and_weekly, alerts_only, or daily; got {notify_mode!r}"
            )

        idle_lookback_days = _env_int("IDLE_LOOKBACK_DAYS", 7, minimum=1, maximum=90)
        idle_early_warn_days = _env_int(
            "IDLE_EARLY_WARN_DAYS", 4, minimum=1, maximum=idle_lookback_days
        )
        account_idle_limit_days = _env_int("ACCOUNT_IDLE_LIMIT_DAYS", 30, minimum=1, maximum=365)
        account_warn_days = _env_int(
            "ACCOUNT_WARN_DAYS", 21, minimum=0, maximum=account_idle_limit_days
        )

        return cls(
            oci_user_ocid=os.getenv("OCI_USER_OCID", "").strip(),
            oci_tenancy_ocid=os.getenv("OCI_TENANCY_OCID", "").strip(),
            oci_fingerprint=os.getenv("OCI_FINGERPRINT", "").strip(),
            oci_region=os.getenv("OCI_REGION", "").strip(),
            oci_private_key=os.getenv("OCI_PRIVATE_KEY", "").strip(),
            oci_private_key_b64=os.getenv("OCI_PRIVATE_KEY_B64", "").strip(),
            oci_key_passphrase=os.getenv("OCI_KEY_PASSPHRASE", "").strip(),
            oci_config_file=os.getenv("OCI_CONFIG_FILE", "").strip(),
            oci_config_profile=os.getenv("OCI_CONFIG_PROFILE", "DEFAULT").strip() or "DEFAULT",
            oci_compartment_ocids=compartments,
            oci_identity_domain_url=os.getenv("OCI_IDENTITY_DOMAIN_URL", "").strip(),
            oci_console_username=os.getenv("OCI_CONSOLE_USERNAME", "").strip(),
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
            idle_lookback_days=idle_lookback_days,
            idle_cpu_p95_threshold=_env_float(
                "IDLE_CPU_P95_THRESHOLD", 20.0, minimum=0.0, maximum=100.0
            ),
            idle_memory_threshold=_env_float(
                "IDLE_MEMORY_THRESHOLD", 20.0, minimum=0.0, maximum=100.0
            ),
            idle_network_threshold=_env_float(
                "IDLE_NETWORK_THRESHOLD", 20.0, minimum=0.0, maximum=100.0
            ),
            idle_early_warn_days=idle_early_warn_days,
            account_idle_limit_days=account_idle_limit_days,
            account_warn_days=account_warn_days,
            notify_mode=notify_mode,
            weekly_summary_day=_parse_weekday(os.getenv("WEEKLY_SUMMARY_DAY"), default=6),
            weekly_summary_hour_utc=_env_int(
                "WEEKLY_SUMMARY_HOUR_UTC", 9, minimum=0, maximum=23
            ),
            weekly_summary_window_hours=_env_int(
                "WEEKLY_SUMMARY_WINDOW_HOURS", 6, minimum=1, maximum=24
            ),
            alert_cooldown_hours=_env_int("ALERT_COOLDOWN_HOURS", 24, minimum=0, maximum=168),
            state_file=Path(os.getenv("STATE_FILE", "state.json").strip() or "state.json"),
            port=_env_int("PORT", 8000, minimum=1, maximum=65535),
            cron_secret=os.getenv("CRON_SECRET", "").strip(),
            scheduler_enabled=_env_bool("SCHEDULER_ENABLED", False),
            check_interval_hours=_env_int("CHECK_INTERVAL_HOURS", 12, minimum=1, maximum=168),
        )


def resolve_private_key(cfg: WatchdogConfig) -> str:
    if cfg.oci_private_key_b64:
        decoded = base64.b64decode(cfg.oci_private_key_b64).decode("utf-8")
        return decoded.strip() + "\n"
    if cfg.oci_private_key:
        pem = cfg.oci_private_key.replace("\\n", "\n").strip()
        return pem + "\n"
    return ""


def build_oci_config(cfg: WatchdogConfig) -> dict[str, str]:
    """Build an OCI SDK config dict from env vars or fallback to ~/.oci/config."""
    import oci

    key_content = resolve_private_key(cfg)
    if key_content:
        missing = [
            name
            for name, val in (
                ("OCI_USER_OCID", cfg.oci_user_ocid),
                ("OCI_TENANCY_OCID", cfg.oci_tenancy_ocid),
                ("OCI_FINGERPRINT", cfg.oci_fingerprint),
                ("OCI_REGION", cfg.oci_region),
            )
            if not val
        ]
        if missing:
            raise ValueError(f"Missing required OCI environment variables: {', '.join(missing)}")

        oci_cfg: dict[str, str] = {
            "user": cfg.oci_user_ocid,
            "tenancy": cfg.oci_tenancy_ocid,
            "fingerprint": cfg.oci_fingerprint,
            "region": cfg.oci_region,
            "key_content": key_content,
        }
        if cfg.oci_key_passphrase:
            oci_cfg["pass_phrase"] = cfg.oci_key_passphrase
        oci.config.validate_config(oci_cfg)
        return oci_cfg

    config_path = cfg.oci_config_file or oci.config.DEFAULT_LOCATION
    oci_cfg = oci.config.from_file(file_location=config_path, profile_name=cfg.oci_config_profile)
    oci.config.validate_config(oci_cfg)
    return oci_cfg
