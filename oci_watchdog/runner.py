from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from .account_monitor import check_account_activity
from .compute_monitor import check_compute_instances
from .config import WatchdogConfig, build_oci_config
from .models import WatchdogReport
from .notifier import (
    decide_notification,
    format_telegram_message,
    load_state,
    save_state,
    send_telegram_message,
    update_state_after_notify,
)

logger = logging.getLogger(__name__)


def collect_report(cfg: WatchdogConfig, now: datetime | None = None) -> WatchdogReport:
    checked_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    report = WatchdogReport(checked_at=checked_at)

    try:
        oci_cfg = build_oci_config(cfg)
    except Exception as exc:
        logger.exception("Failed to initialize OCI configuration")
        report.errors.append(f"OCI configuration error: {exc}")
        return report

    try:
        report.instances = check_compute_instances(oci_cfg, cfg, now=checked_at)
    except Exception as exc:
        logger.exception("Compute instance check failed")
        report.errors.append(f"Compute monitoring error: {exc}")

    try:
        report.account = check_account_activity(oci_cfg, cfg, now=checked_at)
    except Exception as exc:
        logger.exception("Account activity check failed")
        report.errors.append(f"Account activity error: {exc}")

    return report


def run_check(
    cfg: WatchdogConfig,
    dry_run: bool = False,
    force_notify: bool = False,
    force_weekly: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    report = collect_report(cfg, now=now)
    state = load_state(cfg.state_file)
    should_send, kind = decide_notification(
        report,
        cfg,
        state,
        force_notify=force_notify,
        force_weekly=force_weekly,
    )
    message = format_telegram_message(report, kind=kind if kind != "none" else "summary")

    sent = False
    if should_send and not dry_run:
        send_telegram_message(cfg.telegram_bot_token, cfg.telegram_chat_id, message)
        sent = True
        new_state = update_state_after_notify(state, report, kind)
        save_state(cfg.state_file, new_state)
    elif not dry_run:
        new_state = update_state_after_notify(state, report, "none")
        save_state(cfg.state_file, new_state)

    return {
        "report": report.to_dict(),
        "notification": {
            "should_send": should_send,
            "kind": kind,
            "sent": sent,
            "dry_run": dry_run,
            "message": message,
        },
    }
