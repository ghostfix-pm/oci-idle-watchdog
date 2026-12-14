from __future__ import annotations

import html
import json
import logging
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import WatchdogConfig
from .models import AccountActivityReport, InstanceIdleReport, WatchdogReport

logger = logging.getLogger(__name__)

TELEGRAM_MAX_LEN = 4000


def _fmt_pct(value: float | None) -> str:
    return f"{value:.1f}%" if value is not None else "n/a"


def _status_badge(inst: InstanceIdleReport) -> str:
    verdict = inst.verdict
    if verdict == "at_risk":
        return "🔴 AT RISK (7d idle)"
    if verdict == "early_warning":
        return f"🟡 WARNING ({inst.consecutive_idle_days}d idle)"
    if verdict == "not_running":
        return f"⚪ {inst.lifecycle_state}"
    if verdict == "unknown":
        return "⚪ UNKNOWN (metrics missing)"
    return "🟢 OK"


def _account_badge(acct: AccountActivityReport) -> str:
    if acct.at_risk:
        return "🔴 AT RISK"
    if acct.warning:
        return "🟡 WARNING"
    if acct.source == "unavailable":
        return "⚪ UNAVAILABLE"
    return "🟢 OK"


def format_telegram_message(report: WatchdogReport, kind: str = "summary") -> str:
    header_icon = "🚨" if report.has_alerts else "📊"
    title = (
        "OCI Idle Watchdog Alert"
        if kind == "alert" or report.has_alerts
        else "OCI Idle Watchdog Weekly Summary"
    )
    checked_str = report.checked_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"{header_icon} <b>{html.escape(title)}</b>",
        f"<i>Checked: {checked_str}</i>",
        "",
        "<b>1) Compute Reclamation (7-Day &lt;20% Rule)</b>",
    ]

    if not report.instances:
        lines.append("• No non-terminated compute instances found.")
    else:
        for inst in report.instances:
            name = html.escape(inst.display_name)
            shape = html.escape(inst.shape)
            lines.append(f"• <b>{name}</b> (<code>{shape}</code>) — {_status_badge(inst)}")
            if inst.lifecycle_state == "RUNNING":
                mem_part = (
                    f"Mem p95: <b>{_fmt_pct(inst.memory_p95)}</b>"
                    if inst.is_arm_a1 or inst.memory_p95 is not None
                    else "Mem: <i>n/a (non-A1)</i>"
                )
                lines.append(
                    f"  CPU p95: <b>{_fmt_pct(inst.cpu_p95)}</b> | "
                    f"{mem_part} | "
                    f"Net: <b>{_fmt_pct(inst.network_pct)}</b>"
                )
                lines.append(
                    f"  Consecutive idle days: <b>{inst.consecutive_idle_days}/{inst.lookback_days}</b>"
                )
            for note in inst.notes:
                lines.append(f"  <i>Note: {html.escape(note)}</i>")

    acct = report.account
    lines.extend(["", "<b>2) Abandoned Account Policy (30-Day Rule)</b>"])
    lines.append(f"• Status: {_account_badge(acct)} (source: <code>{html.escape(acct.source)}</code>)")
    if acct.username:
        lines.append(f"• User: <code>{html.escape(acct.username)}</code>")
    if acct.last_login_at is not None and acct.days_since_login is not None:
        login_str = acct.last_login_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        remaining = max(0.0, acct.limit_days - acct.days_since_login)
        lines.append(
            f"• Last Console login: <b>{login_str}</b> "
            f"(<b>{acct.days_since_login:.1f}d</b> ago, ~{remaining:.1f}d left)"
        )
    else:
        lines.append("• Last Console login: <b>Unknown / not found in window</b>")

    for note in acct.notes:
        lines.append(f"• <i>{html.escape(note)}</i>")

    if acct.at_risk or acct.warning:
        lines.append("👉 Action: Sign in manually to the OCI Console to reset the 30-day timer.")

    if report.errors:
        lines.extend(["", "<b>Errors</b>"])
        for err in report.errors:
            lines.append(f"• <code>{html.escape(err)}</code>")

    return "\n".join(lines)


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("Failed to read state file %s: %s", path, exc)
        return {}


def save_state(path: Path, state: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except Exception as exc:
        logger.warning("Failed to write state file %s: %s", path, exc)


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _in_weekly_window(now: datetime, cfg: WatchdogConfig) -> bool:
    utc_now = now.astimezone(timezone.utc)
    window = max(1, cfg.weekly_summary_window_hours)
    offset = (utc_now.hour - cfg.weekly_summary_hour_utc) % 24
    if offset >= window:
        return False
    # A window that starts late in the day runs past midnight, so the hours after 00:00
    # belong to the previous day's window: attribute them to the hour it started.
    window_start = utc_now - timedelta(hours=offset)
    return window_start.weekday() == cfg.weekly_summary_day


def decide_notification(
    report: WatchdogReport,
    cfg: WatchdogConfig,
    state: dict[str, Any],
    force_notify: bool = False,
    force_weekly: bool = False,
) -> tuple[bool, str]:
    """Return (should_send, kind) where kind is 'alert' | 'weekly' | 'daily' | 'none'."""
    now = report.checked_at.astimezone(timezone.utc)
    if force_notify:
        return True, ("alert" if report.has_alerts else "weekly")

    if force_weekly:
        return True, "weekly"

    if cfg.notify_mode == "daily":
        return True, ("alert" if report.has_alerts else "daily")

    if report.has_alerts or report.errors:
        last_alert_at = _parse_iso(state.get("last_alert_at"))
        cooldown = timedelta(hours=max(0, cfg.alert_cooldown_hours))
        if last_alert_at is None or (now - last_alert_at) >= cooldown:
            return True, "alert"
        return False, "none"

    if cfg.notify_mode == "alerts_and_weekly" and _in_weekly_window(now, cfg):
        last_weekly_at = _parse_iso(state.get("last_weekly_at"))
        if last_weekly_at is None or (now - last_weekly_at) >= timedelta(hours=20):
            return True, "weekly"

    return False, "none"


def update_state_after_notify(
    state: dict[str, Any],
    report: WatchdogReport,
    kind: str,
) -> dict[str, Any]:
    now_iso = report.checked_at.astimezone(timezone.utc).isoformat()
    updated = dict(state)
    updated["last_checked_at"] = now_iso
    if kind == "alert":
        updated["last_alert_at"] = now_iso
    elif kind in {"weekly", "daily"}:
        updated["last_weekly_at"] = now_iso
    if not report.has_alerts and not report.errors:
        updated.pop("last_alert_at", None)
    return updated


def _split_message(text: str, max_len: int = TELEGRAM_MAX_LEN) -> list[str]:
    if len(text) <= max_len:
        return [text]
    chunks: list[str] = []
    current: list[str] = []
    current_len = 0
    for line in text.splitlines():
        add_len = len(line) + 1
        if current and current_len + add_len > max_len:
            chunks.append("\n".join(current))
            current = [line]
            current_len = len(line)
        else:
            current.append(line)
            current_len += add_len
    if current:
        chunks.append("\n".join(current))
    return chunks


def send_telegram_message(bot_token: str, chat_id: str, text: str) -> None:
    if not bot_token or not chat_id:
        raise ValueError("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set to send notifications.")

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    for chunk in _split_message(text):
        payload = json.dumps(
            {
                "chat_id": chat_id,
                "text": chunk,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                if not body.get("ok"):
                    raise RuntimeError(f"Telegram API error: {body}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Telegram HTTP {exc.code}: {detail}") from exc
