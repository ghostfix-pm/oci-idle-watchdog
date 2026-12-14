from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import oci

from .config import WatchdogConfig
from .models import AccountActivityReport

logger = logging.getLogger(__name__)

USER_STATE_EXTENSION = "urn:ietf:params:scim:schemas:oracle:idcs:extension:userState:User"
USER_STATE_ATTR = "urn_ietf_params_scim_schemas_oracle_idcs_extension_user_state_user"
LOGIN_EVENT_TYPES = {
    "InteractiveLogin",
    "FederatedInteractiveLoginAttempt",
    "com.oraclecloud.identitysignon.interactivelogin",
    "com.oraclecloud.identitysignon.federatedinteractiveloginattempt",
}


def parse_oci_timestamp(raw: Any) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=timezone.utc) if raw.tzinfo is None else raw.astimezone(timezone.utc)
    if isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return None


def _discover_domain_url(oci_cfg: dict[str, str], cfg: WatchdogConfig) -> str | None:
    if cfg.oci_identity_domain_url:
        return cfg.oci_identity_domain_url

    try:
        identity_client = oci.identity.IdentityClient(oci_cfg)
        resp = identity_client.list_domains(
            compartment_id=oci_cfg["tenancy"],
            lifecycle_state="ACTIVE",
        )
        domains = resp.data or []
        if not domains:
            return None
        for domain in domains:
            if getattr(domain, "display_name", "").lower() == "default" and getattr(domain, "url", None):
                return domain.url
        return getattr(domains[0], "url", None)
    except Exception as exc:
        logger.debug("Identity domain discovery unavailable: %s", exc)
        return None


def _check_via_identity_domains(
    oci_cfg: dict[str, str],
    cfg: WatchdogConfig,
    now: datetime,
) -> AccountActivityReport | None:
    domain_url = _discover_domain_url(oci_cfg, cfg)
    if not domain_url:
        return None

    client = oci.identity_domains.IdentityDomainsClient(oci_cfg, service_endpoint=domain_url)
    attributes = f"userName,id,ocid,displayName,active,{USER_STATE_EXTENSION}:lastSuccessfulLoginDate"

    latest_login: datetime | None = None
    matched_username = ""
    target_user_ocid = oci_cfg.get("user", "")
    target_username = cfg.oci_console_username.lower()

    page: str | None = None
    while True:
        resp = client.list_users(attributes=attributes, page=page, limit=100)
        resources = getattr(resp.data, "resources", None) or []
        for user in resources:
            uname = getattr(user, "user_name", "") or ""
            uocid = getattr(user, "ocid", "") or ""
            if target_username and uname.lower() != target_username:
                continue
            if not target_username and target_user_ocid and uocid and uocid != target_user_ocid:
                continue

            ext = getattr(user, USER_STATE_ATTR, None)
            login_dt = parse_oci_timestamp(
                getattr(ext, "last_successful_login_date", None) if ext else None
            )
            if login_dt and (latest_login is None or login_dt > latest_login):
                latest_login = login_dt
                matched_username = uname
            elif not matched_username:
                matched_username = uname

        if getattr(resp, "has_next_page", False):
            page = resp.next_page
        else:
            break

    if latest_login is None and not matched_username:
        return None

    return _build_account_report(
        source="identity_domains",
        username=matched_username or cfg.oci_console_username,
        last_login_at=latest_login,
        cfg=cfg,
        now=now,
    )


def _is_interactive_login_event(event: Any) -> bool:
    event_type = (getattr(event, "event_type", None) or "").strip()
    event_name = (getattr(event, "event_name", None) or "").strip()
    if event_type in LOGIN_EVENT_TYPES or event_type.lower() in LOGIN_EVENT_TYPES:
        return True
    return event_name in {"InteractiveLogin", "FederatedInteractiveLoginAttempt"}


def _check_via_audit_events(
    oci_cfg: dict[str, str],
    cfg: WatchdogConfig,
    now: datetime,
) -> AccountActivityReport:
    """Scan Audit events backward in chunks up to account_idle_limit_days."""
    audit_client = oci.audit.AuditClient(oci_cfg)
    tenancy_id = oci_cfg["tenancy"]
    chunk_days = 5
    lookback = max(cfg.account_idle_limit_days, 30)

    latest_login: datetime | None = None
    matched_username = cfg.oci_console_username

    cursor_end = now.replace(second=0, microsecond=0)
    earliest = cursor_end - timedelta(days=lookback)

    while cursor_end > earliest:
        cursor_start = max(earliest, cursor_end - timedelta(days=chunk_days))
        resp = oci.pagination.list_call_get_all_results(
            audit_client.list_events,
            compartment_id=tenancy_id,
            start_time=cursor_start,
            end_time=cursor_end,
        )
        for event in resp.data or []:
            if not _is_interactive_login_event(event):
                continue
            identity = getattr(event, "identity", None)
            principal = (getattr(identity, "principal_name", None) or "").strip() if identity else ""
            if cfg.oci_console_username and principal.lower() != cfg.oci_console_username.lower():
                continue
            ev_time = parse_oci_timestamp(getattr(event, "event_time", None))
            if ev_time and (latest_login is None or ev_time > latest_login):
                latest_login = ev_time
                matched_username = principal or matched_username

        if latest_login is not None:
            break
        cursor_end = cursor_start

    notes = []
    if latest_login is None:
        notes.append(
            f"No InteractiveLogin audit event found in the last {lookback} days. "
            "Sign in to the OCI Console manually to prevent abandonment."
        )

    return _build_account_report(
        source="audit",
        username=matched_username,
        last_login_at=latest_login,
        cfg=cfg,
        now=now,
        extra_notes=notes,
    )


def _build_account_report(
    source: str,
    username: str,
    last_login_at: datetime | None,
    cfg: WatchdogConfig,
    now: datetime,
    extra_notes: list[str] | None = None,
) -> AccountActivityReport:
    notes = list(extra_notes or [])
    if last_login_at is None:
        return AccountActivityReport(
            source=source,
            username=username,
            last_login_at=None,
            days_since_login=None,
            limit_days=cfg.account_idle_limit_days,
            warn_days=cfg.account_warn_days,
            at_risk=True,
            warning=False,
            notes=notes or ["No console login timestamp recorded; sign in to OCI Console soon."],
        )

    days_since = max(0.0, (now - last_login_at).total_seconds() / 86400.0)
    at_risk = days_since >= cfg.account_idle_limit_days
    warning = (not at_risk) and (days_since >= cfg.account_warn_days)

    return AccountActivityReport(
        source=source,
        username=username,
        last_login_at=last_login_at,
        days_since_login=days_since,
        limit_days=cfg.account_idle_limit_days,
        warn_days=cfg.account_warn_days,
        at_risk=at_risk,
        warning=warning,
        notes=notes,
    )


def check_account_activity(
    oci_cfg: dict[str, str],
    cfg: WatchdogConfig,
    now: datetime | None = None,
) -> AccountActivityReport:
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    try:
        id_report = _check_via_identity_domains(oci_cfg, cfg, now)
        if id_report is not None and id_report.last_login_at is not None:
            return id_report
    except Exception as exc:
        logger.warning("Identity Domains login check failed, falling back to Audit API: %s", exc)

    try:
        return _check_via_audit_events(oci_cfg, cfg, now)
    except Exception as exc:
        logger.warning("Audit login check failed: %s", exc)
        return AccountActivityReport(
            source="unavailable",
            username=cfg.oci_console_username,
            limit_days=cfg.account_idle_limit_days,
            warn_days=cfg.account_warn_days,
            notes=[f"Could not query account login history: {exc}"],
        )
