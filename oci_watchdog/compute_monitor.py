from __future__ import annotations

import logging
import math
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import oci

from .config import WatchdogConfig
from .models import DailyUtilization, InstanceIdleReport

logger = logging.getLogger(__name__)

# Default bandwidth fallbacks (Gbps) for common Always Free shapes if shape_config omits it.
DEFAULT_SHAPE_BANDWIDTH_GBPS = {
    "VM.Standard.E2.1.Micro": 0.48,
}


def percentile(values: list[float], pct: float) -> float | None:
    """Compute linear-interpolated percentile (0-100) for a non-empty list."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return float(ordered[low])
    weight = rank - low
    return float(ordered[low] * (1.0 - weight) + ordered[high] * weight)


def discover_compartments(oci_cfg: dict[str, str], cfg: WatchdogConfig) -> list[str]:
    """Return configured compartments, or tenancy root + active sub-compartments."""
    if cfg.oci_compartment_ocids:
        return cfg.oci_compartment_ocids

    tenancy_id = oci_cfg["tenancy"]
    compartments = [tenancy_id]
    try:
        identity_client = oci.identity.IdentityClient(oci_cfg)
        response = oci.pagination.list_call_get_all_results(
            identity_client.list_compartments,
            compartment_id=tenancy_id,
            compartment_id_in_subtree=True,
            lifecycle_state="ACTIVE",
        )
        for comp in response.data:
            if comp.id not in compartments:
                compartments.append(comp.id)
    except Exception as exc:
        logger.warning("Could not list sub-compartments, scanning tenancy root only: %s", exc)
    return compartments


def resolve_bandwidth_gbps(instance: Any) -> float | None:
    shape_cfg = getattr(instance, "shape_config", None)
    bw = getattr(shape_cfg, "networking_bandwidth_in_gbps", None) if shape_cfg else None
    if bw and bw > 0:
        return float(bw)

    shape = getattr(instance, "shape", "") or ""
    if shape in DEFAULT_SHAPE_BANDWIDTH_GBPS:
        return DEFAULT_SHAPE_BANDWIDTH_GBPS[shape]

    # Ampere A1 Flex allocates 1 Gbps per OCPU up to 4 Gbps
    if "A1.Flex" in shape and shape_cfg:
        ocpus = getattr(shape_cfg, "ocpus", None)
        if ocpus and ocpus > 0:
            return float(min(4.0, float(ocpus)))

    return None


def _extract_datapoints(
    monitoring_client: Any,
    compartment_id: str,
    mql_query: str,
    start_time: datetime,
    end_time: datetime,
) -> list[tuple[datetime, float]]:
    details = oci.monitoring.models.SummarizeMetricsDataDetails(
        namespace="oci_computeagent",
        query=mql_query,
        start_time=start_time,
        end_time=end_time,
        resolution="1h",
    )
    response = monitoring_client.summarize_metrics_data(
        compartment_id=compartment_id,
        summarize_metrics_data_details=details,
    )
    points: list[tuple[datetime, float]] = []
    for series in response.data or []:
        for dp in getattr(series, "aggregated_datapoints", None) or []:
            if dp.value is not None and dp.timestamp is not None:
                ts = dp.timestamp
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                points.append((ts.astimezone(timezone.utc), float(dp.value)))
    points.sort(key=lambda item: item[0])
    return points


def _fetch_network_points(
    monitoring_client: Any,
    compartment_id: str,
    instance_id: str,
    start_time: datetime,
    end_time: datetime,
) -> tuple[list[tuple[datetime, float]], list[tuple[datetime, float]]]:
    """Query NetworksBytesIn/Out rate (bytes/sec), falling back to NetworkBytesIn/Out."""
    in_pts = _extract_datapoints(
        monitoring_client,
        compartment_id,
        f'NetworksBytesIn[1h]{{resourceId="{instance_id}"}}.rate()',
        start_time,
        end_time,
    )
    out_pts = _extract_datapoints(
        monitoring_client,
        compartment_id,
        f'NetworksBytesOut[1h]{{resourceId="{instance_id}"}}.rate()',
        start_time,
        end_time,
    )
    if not in_pts and not out_pts:
        in_pts = _extract_datapoints(
            monitoring_client,
            compartment_id,
            f'NetworkBytesIn[1h]{{resourceId="{instance_id}"}}.rate()',
            start_time,
            end_time,
        )
        out_pts = _extract_datapoints(
            monitoring_client,
            compartment_id,
            f'NetworkBytesOut[1h]{{resourceId="{instance_id}"}}.rate()',
            start_time,
            end_time,
        )
    return in_pts, out_pts


def evaluate_instance_idle(
    instance: Any,
    monitoring_client: Any,
    cfg: WatchdogConfig,
    now: datetime | None = None,
) -> InstanceIdleReport:
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    start_time = now - timedelta(days=cfg.idle_lookback_days)
    shape = getattr(instance, "shape", "") or ""
    is_arm_a1 = "A1" in shape.upper()
    bw_gbps = resolve_bandwidth_gbps(instance)

    report = InstanceIdleReport(
        instance_id=instance.id,
        display_name=getattr(instance, "display_name", instance.id),
        shape=shape,
        lifecycle_state=getattr(instance, "lifecycle_state", "UNKNOWN"),
        compartment_id=instance.compartment_id,
        is_arm_a1=is_arm_a1,
        networking_bandwidth_gbps=bw_gbps,
        lookback_days=cfg.idle_lookback_days,
    )

    if report.lifecycle_state != "RUNNING":
        report.notes.append(f"Instance is {report.lifecycle_state}; live agent metrics unavailable.")
        return report

    cpu_pts = _extract_datapoints(
        monitoring_client,
        instance.compartment_id,
        f'CpuUtilization[1h]{{resourceId="{instance.id}"}}.percentile(0.95)',
        start_time,
        now,
    )
    mem_pts = _extract_datapoints(
        monitoring_client,
        instance.compartment_id,
        f'MemoryUtilization[1h]{{resourceId="{instance.id}"}}.percentile(0.95)',
        start_time,
        now,
    )
    in_pts, out_pts = _fetch_network_points(
        monitoring_client, instance.compartment_id, instance.id, start_time, now
    )

    if not cpu_pts and not mem_pts and not in_pts and not out_pts:
        report.notes.append(
            "No oci_computeagent metrics found. Verify Oracle Cloud Agent monitoring plugin is enabled."
        )
        return report

    cpu_values = [v for _, v in cpu_pts]
    mem_values = [v for _, v in mem_pts]
    report.cpu_p95 = percentile(cpu_values, 95.0)
    report.memory_p95 = percentile(mem_values, 95.0)

    # Group hourly samples by UTC date for daily breakdown & consecutive-day tracking
    daily_cpu: dict[str, list[float]] = defaultdict(list)
    daily_mem: dict[str, list[float]] = defaultdict(list)
    hourly_net_bps: dict[datetime, float] = defaultdict(float)

    for ts, val in cpu_pts:
        daily_cpu[ts.strftime("%Y-%m-%d")].append(val)
    for ts, val in mem_pts:
        daily_mem[ts.strftime("%Y-%m-%d")].append(val)
    for ts, val in in_pts:
        hourly_net_bps[ts] += max(0.0, val)
    for ts, val in out_pts:
        hourly_net_bps[ts] += max(0.0, val)

    daily_net_rates: dict[str, list[float]] = defaultdict(list)
    for ts, bytes_per_sec in sorted(hourly_net_bps.items()):
        daily_net_rates[ts.strftime("%Y-%m-%d")].append(bytes_per_sec)

    if bw_gbps and bw_gbps > 0 and hourly_net_bps:
        avg_bytes_per_sec = sum(hourly_net_bps.values()) / len(hourly_net_bps)
        report.network_pct = ((avg_bytes_per_sec * 8.0) / (bw_gbps * 1e9)) * 100.0
    elif not bw_gbps:
        report.notes.append("Could not determine NIC bandwidth for network utilization %.")
    elif not hourly_net_bps:
        report.notes.append("Network bytes metric missing; network utilization % unavailable.")

    all_dates = sorted(set(daily_cpu) | set(daily_mem) | set(daily_net_rates))
    breakdown: list[DailyUtilization] = []
    for day in all_dates:
        d_cpu = percentile(daily_cpu.get(day, []), 95.0)
        d_mem = percentile(daily_mem.get(day, []), 95.0)
        day_rates = daily_net_rates.get(day, [])
        d_bytes = sum(day_rates) * 3600.0 if day_rates else None
        d_net_pct: float | None = None
        if day_rates and bw_gbps and bw_gbps > 0:
            avg_day_bytes_per_sec = sum(day_rates) / len(day_rates)
            d_net_pct = ((avg_day_bytes_per_sec * 8.0) / (bw_gbps * 1e9)) * 100.0

        day_idle = _is_idle_metrics(
            cpu_p95=d_cpu,
            mem_p95=d_mem,
            net_pct=d_net_pct,
            is_arm_a1=is_arm_a1,
            cfg=cfg,
        )
        breakdown.append(
            DailyUtilization(
                date=day,
                cpu_p95=d_cpu,
                memory_p95=d_mem,
                network_pct=d_net_pct,
                network_bytes_total=d_bytes,
                is_idle=day_idle,
            )
        )

    report.daily_breakdown = breakdown
    report.evaluated_days = sum(1 for d in breakdown if d.is_idle is not None)

    consecutive = 0
    counting_started = False
    for item in reversed(breakdown):
        if item.is_idle is None:
            # The newest day is often still partial (one metric has no sample yet): skip it
            # so a thin today cannot zero a real streak. A hole *inside* the streak still
            # stops the count, since the days after it are not provably consecutive.
            if counting_started:
                break
            continue
        counting_started = True
        if item.is_idle:
            consecutive += 1
        else:
            break
    report.consecutive_idle_days = consecutive

    window_idle = _is_idle_metrics(
        cpu_p95=report.cpu_p95,
        mem_p95=report.memory_p95,
        net_pct=report.network_pct,
        is_arm_a1=is_arm_a1,
        cfg=cfg,
    )
    report.at_risk = bool(
        window_idle is True and report.evaluated_days >= cfg.idle_lookback_days
    )
    report.early_warning = bool(
        not report.at_risk and report.consecutive_idle_days >= cfg.idle_early_warn_days
    )

    if is_arm_a1 and report.memory_p95 is None:
        report.notes.append("MemoryUtilization metric missing for Ampere A1 shape.")

    return report


def _is_idle_metrics(
    cpu_p95: float | None,
    mem_p95: float | None,
    net_pct: float | None,
    is_arm_a1: bool,
    cfg: WatchdogConfig,
) -> bool | None:
    if cpu_p95 is None or net_pct is None:
        return None
    if is_arm_a1 and mem_p95 is None:
        return None

    cpu_idle = cpu_p95 < cfg.idle_cpu_p95_threshold
    net_idle = net_pct < cfg.idle_network_threshold
    mem_idle = True if not is_arm_a1 else (mem_p95 is not None and mem_p95 < cfg.idle_memory_threshold)
    return cpu_idle and net_idle and mem_idle


def check_compute_instances(
    oci_cfg: dict[str, str],
    cfg: WatchdogConfig,
    now: datetime | None = None,
) -> list[InstanceIdleReport]:
    compute_client = oci.core.ComputeClient(oci_cfg)
    monitoring_client = oci.monitoring.MonitoringClient(oci_cfg)
    compartments = discover_compartments(oci_cfg, cfg)

    reports: list[InstanceIdleReport] = []
    seen_ids: set[str] = set()
    for comp_id in compartments:
        resp = oci.pagination.list_call_get_all_results(
            compute_client.list_instances,
            compartment_id=comp_id,
        )
        for inst in resp.data:
            if inst.id in seen_ids or inst.lifecycle_state == "TERMINATED":
                continue
            seen_ids.add(inst.id)
            reports.append(evaluate_instance_idle(inst, monitoring_client, cfg, now=now))
    return reports
