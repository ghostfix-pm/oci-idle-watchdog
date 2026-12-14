from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import types
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


def _install_oci_stub() -> None:
    if "oci" in sys.modules:
        return

    oci_mod = types.ModuleType("oci")
    config_mod = types.ModuleType("oci.config")
    config_mod.DEFAULT_LOCATION = "~/.oci/config"
    config_mod.validate_config = lambda cfg: None
    config_mod.from_file = lambda file_location=None, profile_name="DEFAULT": {}

    monitoring_mod = types.ModuleType("oci.monitoring")
    monitoring_models = types.ModuleType("oci.monitoring.models")

    class SummarizeMetricsDataDetails:
        def __init__(self, **kwargs):
            for k, v in kwargs.items():
                setattr(self, k, v)

    monitoring_models.SummarizeMetricsDataDetails = SummarizeMetricsDataDetails
    monitoring_mod.models = monitoring_models
    monitoring_mod.MonitoringClient = object

    core_mod = types.ModuleType("oci.core")
    core_mod.ComputeClient = object

    identity_mod = types.ModuleType("oci.identity")
    identity_mod.IdentityClient = object

    identity_domains_mod = types.ModuleType("oci.identity_domains")
    identity_domains_mod.IdentityDomainsClient = object

    audit_mod = types.ModuleType("oci.audit")
    audit_mod.AuditClient = object

    pagination_mod = types.ModuleType("oci.pagination")
    pagination_mod.list_call_get_all_results = lambda fn, **kwargs: fn(**kwargs)

    oci_mod.config = config_mod
    oci_mod.monitoring = monitoring_mod
    oci_mod.core = core_mod
    oci_mod.identity = identity_mod
    oci_mod.identity_domains = identity_domains_mod
    oci_mod.audit = audit_mod
    oci_mod.pagination = pagination_mod

    sys.modules["oci"] = oci_mod
    sys.modules["oci.config"] = config_mod
    sys.modules["oci.monitoring"] = monitoring_mod
    sys.modules["oci.monitoring.models"] = monitoring_models
    sys.modules["oci.core"] = core_mod
    sys.modules["oci.identity"] = identity_mod
    sys.modules["oci.identity_domains"] = identity_domains_mod
    sys.modules["oci.audit"] = audit_mod
    sys.modules["oci.pagination"] = pagination_mod


_install_oci_stub()

from oci_watchdog.account_monitor import check_account_activity  # noqa: E402
from oci_watchdog.compute_monitor import evaluate_instance_idle  # noqa: E402
from oci_watchdog.config import WatchdogConfig, resolve_private_key  # noqa: E402
from oci_watchdog.models import AccountActivityReport, InstanceIdleReport, WatchdogReport  # noqa: E402
from oci_watchdog.notifier import (  # noqa: E402
    _in_weekly_window,
    decide_notification,
    format_telegram_message,
    update_state_after_notify,
)
from oci_watchdog.server import (  # noqa: E402
    QueryParameterError,
    WatchdogService,
    make_handler,
    parse_flag,
    parse_mode,
)


class FakeMonitoringClient:
    def __init__(self, series_by_metric: dict[str, list[tuple[datetime, float]]]) -> None:
        self.series_by_metric = series_by_metric
        self.queries: list[str] = []

    def summarize_metrics_data(self, compartment_id: str, summarize_metrics_data_details):
        query = summarize_metrics_data_details.query
        self.queries.append(query)
        metric_name = query.split("[", 1)[0]
        pts = self.series_by_metric.get(metric_name, [])
        dps = [SimpleNamespace(timestamp=ts, value=val) for ts, val in pts]
        return SimpleNamespace(data=[SimpleNamespace(aggregated_datapoints=dps)] if dps else [])


def _hourly_series(
    end_time: datetime, days: int, value: float
) -> list[tuple[datetime, float]]:
    start = end_time - timedelta(days=days)
    total_hours = days * 24
    return [(start + timedelta(hours=h), value) for h in range(total_hours)]


class ConfigTests(unittest.TestCase):
    def test_resolve_private_key_from_b64_and_literal_newlines(self) -> None:
        pem = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
        cfg_b64 = WatchdogConfig(oci_private_key_b64=base64.b64encode(pem.encode()).decode())
        self.assertEqual(resolve_private_key(cfg_b64), pem + "\n")

        cfg_esc = WatchdogConfig(
            oci_private_key="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"
        )
        self.assertEqual(resolve_private_key(cfg_esc), pem + "\n")

    def test_from_env_parses_weekday_and_thresholds(self) -> None:
        env = {
            "WEEKLY_SUMMARY_DAY": "monday",
            "IDLE_CPU_P95_THRESHOLD": "15.5",
            "NOTIFY_MODE": "alerts_and_weekly",
            "OCI_COMPARTMENT_OCIDS": "ocid1.comp.a, ocid1.comp.b",
        }
        with patch.dict(os.environ, env, clear=True):
            cfg = WatchdogConfig.from_env()
        self.assertEqual(cfg.weekly_summary_day, 0)
        self.assertEqual(cfg.idle_cpu_p95_threshold, 15.5)
        self.assertEqual(cfg.oci_compartment_ocids, ["ocid1.comp.a", "ocid1.comp.b"])

    def test_bad_numeric_env_names_the_variable(self) -> None:
        for name, value in (
            ("IDLE_LOOKBACK_DAYS", "7d"),
            ("IDLE_CPU_P95_THRESHOLD", "abc"),
            ("PORT", "80o"),
            ("WEEKLY_SUMMARY_HOUR_UTC", "nine"),
        ):
            with patch.dict(os.environ, {name: value}, clear=True):
                with self.assertRaises(ValueError) as ctx:
                    WatchdogConfig.from_env()
            self.assertIn(name, str(ctx.exception), value)
            self.assertIn(value, str(ctx.exception), value)

    def test_out_of_range_env_is_refused(self) -> None:
        for name, value in (
            ("IDLE_CPU_P95_THRESHOLD", "150"),
            ("IDLE_NETWORK_THRESHOLD", "200"),
            ("WEEKLY_SUMMARY_HOUR_UTC", "24"),
            ("WEEKLY_SUMMARY_HOUR_UTC", "-3"),
            ("WEEKLY_SUMMARY_WINDOW_HOURS", "0"),
            ("IDLE_LOOKBACK_DAYS", "0"),
            ("IDLE_EARLY_WARN_DAYS", "9"),
            ("ACCOUNT_WARN_DAYS", "45"),
            ("CHECK_INTERVAL_HOURS", "0"),
            ("ALERT_COOLDOWN_HOURS", "-9"),
            ("PORT", "70000"),
        ):
            with patch.dict(os.environ, {name: value}, clear=True):
                with self.assertRaises(ValueError) as ctx:
                    WatchdogConfig.from_env()
            self.assertIn(name, str(ctx.exception), value)

    def test_threshold_above_100_cannot_mark_everything_idle(self) -> None:
        # 150% used to be accepted, which makes every instance look idle on that metric.
        with patch.dict(os.environ, {"IDLE_CPU_P95_THRESHOLD": "150"}, clear=True):
            with self.assertRaises(ValueError):
                WatchdogConfig.from_env()
        with patch.dict(os.environ, {"IDLE_CPU_P95_THRESHOLD": "100"}, clear=True):
            self.assertEqual(WatchdogConfig.from_env().idle_cpu_p95_threshold, 100.0)


class ComputeMonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        self.cfg = WatchdogConfig()

    def _make_instance(self, shape: str = "VM.Standard.A1.Flex", bw: float | None = 4.0, state: str = "RUNNING"):
        return SimpleNamespace(
            id="ocid1.instance.oc1..test",
            display_name="arm-node-1",
            shape=shape,
            lifecycle_state=state,
            compartment_id="ocid1.tenancy.oc1..root",
            shape_config=SimpleNamespace(networking_bandwidth_in_gbps=bw, ocpus=4),
        )

    def test_a1_all_below_20_for_7_days_triggers_at_risk(self) -> None:
        inst = self._make_instance()
        # 4 Gbps = 500 MB/s -> 100 KB/s (50 KB/s in + 50 KB/s out) is 0.02%
        client = FakeMonitoringClient(
            {
                "CpuUtilization": _hourly_series(self.now, 7, 5.0),
                "MemoryUtilization": _hourly_series(self.now, 7, 12.0),
                "NetworksBytesIn": _hourly_series(self.now, 7, 50_000.0),
                "NetworksBytesOut": _hourly_series(self.now, 7, 50_000.0),
            }
        )
        report = evaluate_instance_idle(inst, client, self.cfg, now=self.now)
        self.assertTrue(report.at_risk)
        self.assertFalse(report.early_warning)
        self.assertGreaterEqual(report.consecutive_idle_days, 7)
        self.assertAlmostEqual(report.cpu_p95 or 0, 5.0)
        self.assertAlmostEqual(report.memory_p95 or 0, 12.0)
        self.assertAlmostEqual(report.network_pct or 0, 0.02, places=3)
        self.assertTrue(any(".rate()" in q for q in client.queries))

    def test_a1_network_rate_at_or_above_20_is_not_idle(self) -> None:
        inst = self._make_instance(bw=2.0)
        # 2 Gbps = 250 MB/s -> 25 MB/s in + 25 MB/s out = 50 MB/s = 20.0%
        client = FakeMonitoringClient(
            {
                "CpuUtilization": _hourly_series(self.now, 7, 4.0),
                "MemoryUtilization": _hourly_series(self.now, 7, 5.0),
                "NetworksBytesIn": _hourly_series(self.now, 7, 25_000_000.0),
                "NetworksBytesOut": _hourly_series(self.now, 7, 25_000_000.0),
            }
        )
        report = evaluate_instance_idle(inst, client, self.cfg, now=self.now)
        self.assertAlmostEqual(report.network_pct or 0, 20.0, places=3)
        self.assertFalse(report.at_risk)
        self.assertFalse(report.early_warning)
        self.assertEqual(report.consecutive_idle_days, 0)

    def test_a1_memory_above_20_is_not_idle(self) -> None:
        inst = self._make_instance()
        client = FakeMonitoringClient(
            {
                "CpuUtilization": _hourly_series(self.now, 7, 4.0),
                "MemoryUtilization": _hourly_series(self.now, 7, 35.0),
                "NetworksBytesIn": _hourly_series(self.now, 7, 10_000.0),
                "NetworksBytesOut": _hourly_series(self.now, 7, 10_000.0),
            }
        )
        report = evaluate_instance_idle(inst, client, self.cfg, now=self.now)
        self.assertFalse(report.at_risk)
        self.assertFalse(report.early_warning)
        self.assertEqual(report.consecutive_idle_days, 0)

    def test_e2_micro_early_warning_without_memory_metric(self) -> None:
        inst = self._make_instance(shape="VM.Standard.E2.1.Micro", bw=0.48)
        # 5 recent idle days, 2 earlier active days
        cpu = _hourly_series(self.now - timedelta(days=5), 2, 40.0) + _hourly_series(self.now, 5, 3.0)
        net = _hourly_series(self.now, 7, 5_000.0)
        client = FakeMonitoringClient(
            {
                "CpuUtilization": cpu,
                "NetworkBytesIn": net,
                "NetworkBytesOut": net,
            }
        )
        report = evaluate_instance_idle(inst, client, self.cfg, now=self.now)
        self.assertFalse(report.at_risk)
        self.assertTrue(report.early_warning)
        self.assertEqual(report.consecutive_idle_days, 5)

    def test_stopped_instance_reports_note(self) -> None:
        inst = self._make_instance(state="STOPPED")
        report = evaluate_instance_idle(inst, FakeMonitoringClient({}), self.cfg, now=self.now)
        self.assertFalse(report.at_risk)
        self.assertIn("STOPPED", report.notes[0])

    def test_undecidable_metrics_report_unknown_not_ok(self) -> None:
        idle = {
            "CpuUtilization": _hourly_series(self.now, 7, 0.4),
            "MemoryUtilization": _hourly_series(self.now, 7, 3.0),
            "NetworksBytesIn": _hourly_series(self.now, 7, 1_000.0),
            "NetworksBytesOut": _hourly_series(self.now, 7, 1_000.0),
        }

        # An AMD flex shape whose shape_config carries no bandwidth: the rule cannot judge it.
        unknown_bw = evaluate_instance_idle(
            self._make_instance(shape="VM.Standard.E4.Flex", bw=None),
            FakeMonitoringClient(dict(idle)),
            self.cfg,
            now=self.now,
        )
        self.assertFalse(unknown_bw.at_risk)
        self.assertEqual(unknown_bw.evaluated_days, 0)
        self.assertEqual(unknown_bw.verdict, "unknown")
        self.assertTrue(any("NIC bandwidth" in note for note in unknown_bw.notes))
        badge_line = [
            line
            for line in format_telegram_message(WatchdogReport(checked_at=self.now, instances=[unknown_bw])).splitlines()
            if "arm-node-1" in line
        ]
        self.assertTrue(badge_line and "UNKNOWN" in badge_line[0], badge_line)

        # No agent metrics at all: also unjudgeable, not "OK".
        silent = evaluate_instance_idle(
            self._make_instance(shape="VM.Standard.E2.1.Micro", bw=0.48),
            FakeMonitoringClient({}),
            self.cfg,
            now=self.now,
        )
        self.assertEqual(silent.verdict, "unknown")

        # Ampere A1 without the memory metric: the 7-day rule requires it.
        no_mem = evaluate_instance_idle(
            self._make_instance(),
            FakeMonitoringClient(
                {k: v for k, v in idle.items() if k != "MemoryUtilization"}
            ),
            self.cfg,
            now=self.now,
        )
        self.assertEqual(no_mem.verdict, "unknown")

        # Fully measured and busy: the only case that earns 🟢 OK.
        busy = evaluate_instance_idle(
            self._make_instance(),
            FakeMonitoringClient(
                {
                    "CpuUtilization": _hourly_series(self.now, 7, 40.0),
                    "MemoryUtilization": _hourly_series(self.now, 7, 55.0),
                    "NetworksBytesIn": _hourly_series(self.now, 7, 5_000_000.0),
                    "NetworksBytesOut": _hourly_series(self.now, 7, 5_000_000.0),
                }
            ),
            self.cfg,
            now=self.now,
        )
        self.assertEqual(busy.verdict, "ok")

        # The verdict travels in the JSON payload used by /status.
        self.assertEqual(
            WatchdogReport(checked_at=self.now, instances=[unknown_bw]).to_dict()["instances"][0]["verdict"],
            "unknown",
        )

    def test_partial_newest_day_does_not_reset_the_idle_streak(self) -> None:
        inst = self._make_instance(shape="VM.Standard.A1.Flex", bw=4.0)
        client = FakeMonitoringClient(
            {
                "CpuUtilization": _hourly_series(self.now, 7, 0.5),
                "MemoryUtilization": _hourly_series(self.now, 7, 2.0),
                # Network samples stop a day short, so today cannot be judged yet.
                "NetworksBytesIn": _hourly_series(self.now - timedelta(days=1), 7, 100.0),
                "NetworksBytesOut": _hourly_series(self.now - timedelta(days=1), 7, 100.0),
            }
        )
        report = evaluate_instance_idle(inst, client, self.cfg, now=self.now)
        self.assertIsNone(report.daily_breakdown[-1].is_idle)
        self.assertEqual(report.consecutive_idle_days, 7)
        self.assertTrue(report.at_risk)

    def test_a_gap_inside_the_streak_still_stops_the_count(self) -> None:
        inst = self._make_instance(shape="VM.Standard.A1.Flex", bw=4.0)
        busy_day = self.now.date() - timedelta(days=4)
        cpu = [
            (ts, 60.0 if ts.date() == busy_day else 0.5)
            for ts, _ in _hourly_series(self.now, 7, 0.0)
        ]
        client = FakeMonitoringClient(
            {
                "CpuUtilization": cpu,
                "MemoryUtilization": _hourly_series(self.now, 7, 2.0),
                "NetworksBytesIn": _hourly_series(self.now, 7, 100.0),
                "NetworksBytesOut": _hourly_series(self.now, 7, 100.0),
            }
        )
        report = evaluate_instance_idle(inst, client, self.cfg, now=self.now)
        self.assertEqual(report.consecutive_idle_days, 4)
        self.assertFalse(report.at_risk)


class AccountMonitorTests(unittest.TestCase):
    def test_identity_domains_warning_threshold(self) -> None:
        now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        cfg = WatchdogConfig(account_warn_days=21, account_idle_limit_days=30)
        login_dt = (now - timedelta(days=23)).isoformat()

        fake_user = SimpleNamespace(
            user_name="admin@example.com",
            ocid="ocid1.user.oc1..u1",
            id="u1",
            urn_ietf_params_scim_schemas_oracle_idcs_extension_user_state_user=SimpleNamespace(
                last_successful_login_date=login_dt
            ),
        )
        fake_id_client = SimpleNamespace(
            list_domains=lambda **kwargs: SimpleNamespace(
                data=[SimpleNamespace(display_name="Default", url="https://idcs-123.identity.oraclecloud.com")]
            )
        )
        fake_domains_client = SimpleNamespace(
            list_users=lambda **kwargs: SimpleNamespace(
                data=SimpleNamespace(resources=[fake_user]),
                has_next_page=False,
                next_page=None,
            )
        )

        with (
            patch("oci_watchdog.account_monitor.oci.identity.IdentityClient", return_value=fake_id_client),
            patch(
                "oci_watchdog.account_monitor.oci.identity_domains.IdentityDomainsClient",
                return_value=fake_domains_client,
            ),
        ):
            report = check_account_activity(
                {"tenancy": "ocid1.tenancy.oc1..t1", "user": "ocid1.user.oc1..u1"},
                cfg,
                now=now,
            )

        self.assertEqual(report.source, "identity_domains")
        self.assertTrue(report.warning)
        self.assertFalse(report.at_risk)
        self.assertAlmostEqual(report.days_since_login or 0, 23.0, places=2)

    def test_audit_fallback_detects_at_risk_when_no_login_in_30d(self) -> None:
        now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        cfg = WatchdogConfig(account_warn_days=21, account_idle_limit_days=30)
        fake_id_client = SimpleNamespace(list_domains=lambda **kwargs: SimpleNamespace(data=[]))
        fake_audit_client = SimpleNamespace(list_events=lambda **kwargs: SimpleNamespace(data=[]))

        with (
            patch("oci_watchdog.account_monitor.oci.identity.IdentityClient", return_value=fake_id_client),
            patch("oci_watchdog.account_monitor.oci.audit.AuditClient", return_value=fake_audit_client),
        ):
            report = check_account_activity(
                {"tenancy": "ocid1.tenancy.oc1..t1", "user": "ocid1.user.oc1..u1"},
                cfg,
                now=now,
            )

        self.assertEqual(report.source, "audit")
        self.assertTrue(report.at_risk)
        self.assertIsNone(report.last_login_at)


class NotifierTests(unittest.TestCase):
    def _healthy_report(self, when: datetime) -> WatchdogReport:
        return WatchdogReport(
            checked_at=when,
            instances=[
                InstanceIdleReport(
                    instance_id="ocid1.instance.1",
                    display_name="ampere-box",
                    shape="VM.Standard.A1.Flex",
                    lifecycle_state="RUNNING",
                    compartment_id="ocid1.tenancy.1",
                    is_arm_a1=True,
                    networking_bandwidth_gbps=4.0,
                    lookback_days=7,
                    cpu_p95=28.5,
                    memory_p95=45.0,
                    network_pct=1.2,
                    consecutive_idle_days=0,
                    evaluated_days=7,
                )
            ],
            account=AccountActivityReport(
                source="identity_domains",
                username="furia@example.com",
                last_login_at=when - timedelta(days=5),
                days_since_login=5.0,
            ),
        )

    def test_alerts_and_weekly_policy(self) -> None:
        cfg = WatchdogConfig(
            notify_mode="alerts_and_weekly",
            weekly_summary_day=6,  # Sunday
            weekly_summary_hour_utc=9,
            weekly_summary_window_hours=6,
            alert_cooldown_hours=24,
        )
        # Monday healthy -> no notification
        monday = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
        report = self._healthy_report(monday)
        should_send, kind = decide_notification(report, cfg, {})
        self.assertFalse(should_send)
        self.assertEqual(kind, "none")

        # Sunday 10:00 UTC healthy -> sends weekly summary once
        sunday = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        sunday_report = self._healthy_report(sunday)
        should_send, kind = decide_notification(sunday_report, cfg, {})
        self.assertTrue(should_send)
        self.assertEqual(kind, "weekly")

        state = update_state_after_notify({}, sunday_report, kind)
        # Second check 2 hours later on Sunday -> deduped
        should_send2, _ = decide_notification(
            self._healthy_report(sunday + timedelta(hours=2)), cfg, state
        )
        self.assertFalse(should_send2)

        # Alert on Monday -> sends immediately, then suppressed by cooldown
        alert_report = self._healthy_report(monday)
        alert_report.instances[0].at_risk = True
        should_send3, kind3 = decide_notification(alert_report, cfg, state)
        self.assertTrue(should_send3)
        self.assertEqual(kind3, "alert")

        state2 = update_state_after_notify(state, alert_report, "alert")
        should_send4, _ = decide_notification(
            alert_report, cfg, state2
        )
        self.assertFalse(should_send4)

    def test_weekly_window_crosses_midnight(self) -> None:
        cfg = WatchdogConfig(
            weekly_summary_day=6,  # Sunday
            weekly_summary_hour_utc=22,
            weekly_summary_window_hours=6,
        )
        sunday = datetime(2026, 12, 13, tzinfo=timezone.utc)
        monday = sunday + timedelta(days=1)
        sunday_hours = [h for h in range(24) if _in_weekly_window(sunday.replace(hour=h), cfg)]
        monday_hours = [h for h in range(24) if _in_weekly_window(monday.replace(hour=h), cfg)]
        # 22:00-03:59 UTC, i.e. four of the six hours land on the next calendar day.
        self.assertEqual(sunday_hours, [22, 23])
        self.assertEqual(monday_hours, [0, 1, 2, 3])
        # Off-window day and hour stay silent.
        self.assertFalse(_in_weekly_window(datetime(2026, 12, 15, 1, tzinfo=timezone.utc), cfg))
        self.assertFalse(_in_weekly_window(monday.replace(hour=4), cfg))

    def test_cli_reports_a_bad_env_var_and_exits_2(self) -> None:
        from oci_watchdog.__main__ import main as cli_main

        with patch.dict(os.environ, {"IDLE_LOOKBACK_DAYS": "7d"}, clear=True):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                code = cli_main(["--dry-run"])
        self.assertEqual(code, 2)
        self.assertIn("IDLE_LOOKBACK_DAYS", buf.getvalue())
        self.assertIn("7d", buf.getvalue())

    def test_message_formatting_escapes_html(self) -> None:
        now = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
        report = self._healthy_report(now)
        report.instances[0].display_name = "<prod & web>"
        msg = format_telegram_message(report, kind="weekly")
        self.assertIn("&lt;prod &amp; web&gt;", msg)
        self.assertIn("Compute Reclamation", msg)
        self.assertIn("Abandoned Account Policy", msg)


class ServerTests(unittest.TestCase):
    def _serve(self, cfg: WatchdogConfig, handler_factory=make_handler):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_factory(WatchdogService(cfg)))
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return server, server.server_address[1]

    def test_run_rejects_unparseable_trigger_parameters(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = WatchdogConfig(
                cron_secret="top-secret",
                state_file=Path(tmpdir) / "state.json",
            )
            server, port = self._serve(cfg)
            try:
                for query, param in (
                    ("dry_run=maybe", "dry_run"),
                    ("dry_run=2", "dry_run"),
                    ("async=maybe", "async"),
                    ("async=off&dry_run=nope", "dry_run"),
                    ("mode=weekely", "mode"),
                    ("mode=alert", "mode"),
                ):
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(
                            f"http://127.0.0.1:{port}/run?token=top-secret&{query}", data=None
                        )
                    self.assertEqual(ctx.exception.code, 400, query)
                    body = json.loads(ctx.exception.read().decode("utf-8"))
                    ctx.exception.close()
                    self.assertIn(param, body["error"])

                # A caller asking for a dry run must never get a real notification.
                fake_result = {
                    "report": {"errors": []},
                    "notification": {"should_send": True, "kind": "alert", "sent": False},
                }
                seen: list[dict[str, bool]] = []

                def fake_check(cfg_arg, dry_run=False, force_notify=False, force_weekly=False):
                    seen.append(
                        {
                            "dry_run": dry_run,
                            "force_notify": force_notify,
                            "force_weekly": force_weekly,
                        }
                    )
                    return fake_result

                with patch("oci_watchdog.runner.run_check", side_effect=fake_check):
                    for query, expected in (
                        ("dry_run=1", {"dry_run": True, "force_notify": False, "force_weekly": False}),
                        ("dry_run=yes", {"dry_run": True, "force_notify": False, "force_weekly": False}),
                        ("dry_run=true", {"dry_run": True, "force_notify": False, "force_weekly": False}),
                        ("dry_run=0", {"dry_run": False, "force_notify": False, "force_weekly": False}),
                        ("mode=weekly", {"dry_run": False, "force_notify": False, "force_weekly": True}),
                        ("mode=force", {"dry_run": False, "force_notify": True, "force_weekly": False}),
                        ("", {"dry_run": False, "force_notify": False, "force_weekly": False}),
                    ):
                        with urllib.request.urlopen(
                            f"http://127.0.0.1:{port}/run?token=top-secret&{query}", data=None
                        ) as resp:
                            self.assertEqual(resp.status, 200, query)
                            resp.read()
                        self.assertEqual(seen[-1], expected, query)

                    # async=1 is what a cron service actually sends: it must not run in-line.
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/run?token=top-secret&async=1&dry_run=1", data=None
                    ) as resp:
                        self.assertEqual(resp.status, 202)
                        body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(body["mode"], "check")
                    self.assertTrue(body["dry_run"])
            finally:
                server.shutdown()
                server.server_close()

    def test_flag_and_mode_parsing(self) -> None:
        for raw in ("1", "true", "TRUE", " yes ", "on"):
            self.assertTrue(parse_flag({"dry_run": [raw]}, "dry_run"), raw)
        for raw in ("0", "false", "no", "off", ""):
            self.assertFalse(parse_flag({"dry_run": [raw]}, "dry_run"), raw)
        self.assertFalse(parse_flag({}, "dry_run"))
        with self.assertRaises(QueryParameterError):
            parse_flag({"async": ["2"]}, "async")

        self.assertEqual(parse_mode({}), "check")
        self.assertEqual(parse_mode({"mode": [" Weekly "]}), "weekly")
        with self.assertRaises(QueryParameterError) as ctx:
            parse_mode({"mode": ["summary"]})
        self.assertIn("weekly", str(ctx.exception))

    def test_health_and_authorized_run_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = WatchdogConfig(
                cron_secret="top-secret",
                state_file=Path(tmpdir) / "state.json",
            )
            service = WatchdogService(cfg)
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(service))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health") as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(body["status"], "ok")

                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/run")
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                fake_result = {
                    "report": {"errors": []},
                    "notification": {"should_send": False, "kind": "none", "sent": False},
                }
                with patch("oci_watchdog.runner.run_check", return_value=fake_result):
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/run?token=top-secret&dry_run=true"
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        data = json.loads(resp.read().decode("utf-8"))
                        self.assertEqual(data["notification"]["kind"], "none")

                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/run?token=top-secret&async=true&dry_run=true"
                    ) as resp:
                        self.assertEqual(resp.status, 202)
                        async_data = json.loads(resp.read().decode("utf-8"))
                        self.assertIn(async_data["status"], {"accepted", "already_running"})
                        self.assertTrue(async_data["async"])
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
