"""Executes one queued report: build a per-target scope, scan, store the result, set the verdict."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime

from security_headers_analyzer.collector.errors import ScanError
from security_headers_analyzer.collector.http_client import FetchOptions
from security_headers_analyzer.collector.scope import Scope, ScopeEntry
from security_headers_analyzer.engine.scoring import exceeds_threshold
from security_headers_analyzer.models import ScanResult, Severity
from security_headers_analyzer.registry.service import RegistryService
from security_headers_analyzer.registry.store import Report, StoreUnavailable
from security_headers_analyzer.scanner import run_scan

log = logging.getLogger("security_headers_analyzer.runner")
ScanFn = Callable[..., ScanResult]


class ScanRunner:
    def __init__(
        self,
        service: RegistryService,
        *,
        scan_fn: ScanFn = run_scan,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.service = service
        self.store = service.store
        self.scan_fn = scan_fn
        self.clock = clock or service.clock

    def execute(self, report: Report) -> None:
        target = self.store.get_target_by_id(report.target_id)
        if target is None or target.archived:
            self._finish(
                report,
                status="cancelled",
                verdict=None,
                error="target is archived or no longer exists",
            )
            return
        # The scope contains only this target's hosts: a redirect anywhere else is refused.
        scope = Scope(targets=[ScopeEntry(host=h, owner=target.owner) for h in target.scope_hosts])
        opts = FetchOptions(
            allow_private=target.allow_private and self.service.caps.allow_private_targets,
            max_requests=target.max_requests,
            delay=target.delay,
            scope=scope,
        )
        try:
            result = self.scan_fn(
                target.url,
                opts,
                profile=target.profile,
                routes=target.routes,
                probe_404=target.probe_404,
                check_http_redirect=target.check_http_redirect,
                scope_entry={
                    "host": target.host,
                    "owner": target.owner,
                    "note": f"{target.code} {target.name}",
                },
            )
            result.registry = {
                "report_id": report.report_id,
                "target_code": target.code,
                "target_name": target.name,
                "trigger": report.trigger,
                "schedule_code": report.schedule_code or "",
            }
            failed = report.fail_on != "none" and exceeds_threshold(
                result.findings, Severity(report.fail_on)
            )
            self._finish(
                report,
                status="completed",
                verdict="FAIL" if failed else "PASS",
                summary=result.summary,
                final_url=result.final_url,
                http_status=result.status_code,
                requests_made=result.requests_made,
                tool_version=result.tool_version,
                schema_version=result.schema_version,
                result=result.model_dump_json(),
            )
        except StoreUnavailable:
            raise  # nothing can be stored now; the lease runs out and the scan is repeated
        except ScanError as exc:
            self._fail(report, str(exc)[:500])
        except Exception as exc:  # a bug must never kill a worker thread
            log.exception("unexpected error while running %s", report.report_id)
            self._fail(report, f"internal error ({type(exc).__name__}); see the server log")

    def _fail(self, report: Report, message: str) -> None:
        self._finish(report, status="failed", verdict=None, error=message)

    def _finish(self, report: Report, *, status: str, **outcome) -> None:  # noqa: ANN003
        stored = self.store.finish_report(report, now=self.clock(), status=status, **outcome)
        details = {"report_id": report.report_id, "attempt": report.attempts}
        if stored:
            verdict = outcome.get("verdict")
            log.info("scan finished", extra={**details, "status": status, "verdict": verdict})
        else:
            log.warning("result dropped: another attempt owns this report", extra=details)
