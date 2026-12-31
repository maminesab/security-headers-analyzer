"""CSV report: one row per failed finding, hardened against spreadsheet formula injection."""

from __future__ import annotations

import csv
import io

from security_headers_analyzer.models import ScanResult, Status

COLUMNS = [
    "rule_id",
    "severity",
    "confidence",
    "priority",
    "category",
    "asset",
    "title",
    "recommendation",
]
_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def neutralise(value: object) -> str:
    text = str(value)
    return "'" + text if text.startswith(_DANGEROUS) else text


def render_csv(result: ScanResult) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(COLUMNS)
    for f in result.findings:
        if f.status is not Status.FAIL:
            continue
        writer.writerow(
            [
                neutralise(v)
                for v in (
                    f.rule_id,
                    f.severity.value,
                    f.confidence.value,
                    f.priority,
                    f.category,
                    f.asset,
                    f.title,
                    f.recommendation,
                )
            ]
        )
    return buffer.getvalue()
