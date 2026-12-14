from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class DailyUtilization:
    date: str
    cpu_p95: float | None = None
    memory_p95: float | None = None
    network_pct: float | None = None
    network_bytes_total: float | None = None
    is_idle: bool | None = None


@dataclass(slots=True)
class InstanceIdleReport:
    instance_id: str
    display_name: str
    shape: str
    lifecycle_state: str
    compartment_id: str
    is_arm_a1: bool
    networking_bandwidth_gbps: float | None
    lookback_days: int
    cpu_p95: float | None = None
    memory_p95: float | None = None
    network_pct: float | None = None
    consecutive_idle_days: int = 0
    evaluated_days: int = 0
    at_risk: bool = False
    early_warning: bool = False
    daily_breakdown: list[DailyUtilization] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        """What the 7-day rule concluded: at_risk | early_warning | ok | unknown | not_running.

        `unknown` is a state of its own: the instance is running but at least one metric the
        rule needs (CPU, NIC bandwidth, memory on A1) could not be read, so it can be neither
        cleared nor flagged. Folding it into "ok" reported a green instance that may well be
        reclaimed.
        """
        if self.at_risk:
            return "at_risk"
        if self.early_warning:
            return "early_warning"
        if self.lifecycle_state != "RUNNING":
            return "not_running"
        if self.cpu_p95 is None or self.network_pct is None or (self.is_arm_a1 and self.memory_p95 is None):
            return "unknown"
        return "ok"


@dataclass(slots=True)
class AccountActivityReport:
    source: str  # "identity_domains" | "audit" | "unavailable"
    username: str = ""
    last_login_at: datetime | None = None
    days_since_login: float | None = None
    limit_days: int = 30
    warn_days: int = 21
    at_risk: bool = False
    warning: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class WatchdogReport:
    checked_at: datetime
    instances: list[InstanceIdleReport] = field(default_factory=list)
    account: AccountActivityReport = field(
        default_factory=lambda: AccountActivityReport(source="unavailable")
    )
    errors: list[str] = field(default_factory=list)

    @property
    def has_alerts(self) -> bool:
        if self.account.at_risk or self.account.warning:
            return True
        return any(inst.at_risk or inst.early_warning for inst in self.instances)

    def to_dict(self) -> dict[str, Any]:
        def _convert(obj: Any) -> Any:
            if isinstance(obj, datetime):
                return obj.isoformat()
            if isinstance(obj, list):
                return [_convert(x) for x in obj]
            if isinstance(obj, dict):
                return {k: _convert(v) for k, v in obj.items()}
            return obj

        payload = _convert(asdict(self))
        for item, inst in zip(payload.get("instances", []), self.instances):
            item["verdict"] = inst.verdict
        return payload
