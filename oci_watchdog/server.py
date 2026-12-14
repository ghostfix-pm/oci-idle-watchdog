from __future__ import annotations

import hmac
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .config import WatchdogConfig

logger = logging.getLogger(__name__)

TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "off"})
# "" (parameter omitted) is a plain scheduled check.
RUN_MODES = {"": "check", "check": "check", "weekly": "weekly", "force": "force"}


class QueryParameterError(ValueError):
    """A query parameter was supplied with a value the endpoint cannot honour."""


def parse_flag(query: dict[str, list[str]], name: str) -> bool:
    """Parse a boolean query parameter, refusing values instead of guessing false.

    `?dry_run=1` used to read as False, so a run the caller asked to keep offline sent a
    real Telegram alert; `?async=1` ran the check synchronously and could hit the HTTP
    timeout the async mode exists to avoid.
    """
    raw = ((query.get(name) or [""])[0]).strip().lower()
    if not raw:
        return False
    if raw in TRUE_VALUES:
        return True
    if raw in FALSE_VALUES:
        return False
    accepted = ", ".join(sorted(TRUE_VALUES | FALSE_VALUES))
    raise QueryParameterError(f"{name} must be one of {accepted}; got {raw!r}")


def parse_mode(query: dict[str, list[str]]) -> str:
    raw = ((query.get("mode") or [""])[0]).strip().lower()
    if raw not in RUN_MODES:
        accepted = ", ".join(sorted(mode for mode in RUN_MODES if mode))
        raise QueryParameterError(f"mode must be one of {accepted}; got {raw!r}")
    return RUN_MODES[raw]



class WatchdogService:
    """Thread-safe coordinator for HTTP triggers and optional background loop."""

    def __init__(self, cfg: WatchdogConfig) -> None:
        self.cfg = cfg
        self._lock = threading.Lock()
        self.last_result: dict[str, Any] | None = None
        self.last_error: str | None = None

    def execute_check(
        self,
        dry_run: bool = False,
        force_notify: bool = False,
        force_weekly: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            try:
                from .runner import run_check

                result = run_check(
                    self.cfg,
                    dry_run=dry_run,
                    force_notify=force_notify,
                    force_weekly=force_weekly,
                )
                self.last_result = result
                self.last_error = None
                return result
            except Exception as exc:
                logger.exception("Watchdog run failed")
                self.last_error = str(exc)
                raise

    def trigger_async(
        self,
        dry_run: bool = False,
        force_notify: bool = False,
        force_weekly: bool = False,
    ) -> bool:
        if self._lock.locked():
            return False

        def _worker() -> None:
            try:
                self.execute_check(
                    dry_run=dry_run,
                    force_notify=force_notify,
                    force_weekly=force_weekly,
                )
            except Exception:
                pass

        thread = threading.Thread(target=_worker, name="watchdog-async-run", daemon=True)
        thread.start()
        return True

    def start_scheduler(self) -> threading.Thread | None:
        if not self.cfg.scheduler_enabled:
            return None

        interval_seconds = self.cfg.check_interval_hours * 3600

        def _loop() -> None:
            logger.info(
                "Background scheduler started (interval=%sh)", self.cfg.check_interval_hours
            )
            while True:
                try:
                    self.execute_check()
                except Exception:
                    pass
                time.sleep(interval_seconds)

        thread = threading.Thread(target=_loop, name="watchdog-scheduler", daemon=True)
        thread.start()
        return thread


def make_handler(service: WatchdogService) -> type[BaseHTTPRequestHandler]:
    class WatchdogHandler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _is_authorized(self, query: dict[str, list[str]]) -> bool:
            secret = service.cfg.cron_secret
            if not secret:
                return True
            auth = self.headers.get("Authorization", "")
            bearer = auth[7:].strip() if auth.startswith("Bearer ") else ""
            token = (query.get("token") or [""])[0]
            return hmac.compare_digest(bearer, secret) or hmac.compare_digest(token, secret)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)

            if parsed.path in {"/", "/health"}:
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "scheduler_enabled": service.cfg.scheduler_enabled,
                        "notify_mode": service.cfg.notify_mode,
                    },
                )
                return

            if parsed.path == "/status":
                if not self._is_authorized(query):
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                self._send_json(
                    200,
                    {
                        "last_result": service.last_result,
                        "last_error": service.last_error,
                    },
                )
                return

            if parsed.path == "/run":
                self._handle_run(query)
                return

            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)
            if parsed.path == "/run":
                self._handle_run(query)
                return
            self._send_json(404, {"error": "Not found"})

        def _handle_run(self, query: dict[str, list[str]]) -> None:
            if not self._is_authorized(query):
                self._send_json(401, {"error": "Unauthorized"})
                return

            try:
                mode = parse_mode(query)
                dry_run = parse_flag(query, "dry_run")
                run_async = parse_flag(query, "async")
            except QueryParameterError as exc:
                self._send_json(400, {"error": str(exc)})
                return

            force_weekly = mode == "weekly"
            force_notify = mode == "force"

            if run_async:
                started = service.trigger_async(
                    dry_run=dry_run,
                    force_notify=force_notify,
                    force_weekly=force_weekly,
                )
                self._send_json(
                    202,
                    {
                        "status": "accepted" if started else "already_running",
                        "async": True,
                        "mode": mode,
                        "dry_run": dry_run,
                    },
                )
                return

            try:
                result = service.execute_check(
                    dry_run=dry_run,
                    force_notify=force_notify,
                    force_weekly=force_weekly,
                )
                self._send_json(200, result)
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

        def log_message(self, format: str, *args: Any) -> None:
            logger.info("%s - %s", self.address_string(), format % args)

    return WatchdogHandler


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    try:
        cfg = WatchdogConfig.from_env()
    except ValueError as exc:
        # Answer before the server listens: a typo in an env var must not leave a
        # service that looks healthy and never checks anything.
        logger.error("Configuration error: %s", exc)
        raise SystemExit(2) from None
    service = WatchdogService(cfg)
    service.start_scheduler()

    server = ThreadingHTTPServer(("0.0.0.0", cfg.port), make_handler(service))
    logger.info("Listening on 0.0.0.0:%d", cfg.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down server")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
