"""SARIF 2.1.0 report: only failed findings become results."""

from __future__ import annotations

import hashlib
import json

from security_headers_analyzer.engine.rules import get_rule
from security_headers_analyzer.models import ScanResult, Severity, Status

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def fingerprint(rule_id: str, asset: str, evidence_keys: list[str]) -> str:
    """Stable across runs; built from names only, never from raw (untrusted) header values."""
    basis = "|".join([rule_id, asset, ",".join(sorted(evidence_keys))])
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _message(title: str, evidence: dict) -> str:
    if not evidence:
        return title
    bits = "; ".join(f"{k}={v}" for k, v in list(evidence.items())[:3])
    return f"{title}. Evidence: {bits}"[:400]


def render_sarif(result: ScanResult) -> str:
    failures = [f for f in result.findings if f.status is Status.FAIL]
    rule_ids = sorted({f.rule_id for f in failures})
    rules = []
    for rule_id in rule_ids:
        meta = get_rule(rule_id)
        entry = {
            "id": meta.id,
            "name": meta.id,
            "shortDescription": {"text": meta.title},
            "fullDescription": {"text": meta.rationale},
            "help": {"text": meta.recommendation},
            "defaultConfiguration": {"level": _LEVEL[meta.severity]},
            "properties": {"category": meta.category, "tags": ["security", meta.category]},
        }
        if meta.references:
            entry["helpUri"] = meta.references[0]
        rules.append(entry)
    results = []
    for f in failures:
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_ids.index(f.rule_id),
                "level": _LEVEL[f.severity],
                "message": {"text": _message(f.title, f.evidence)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.asset}}}],
                "partialFingerprints": {
                    "securityHeaders/v1": fingerprint(f.rule_id, f.asset, list(f.evidence))
                },
                "properties": {
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "priority": f.priority,
                },
            }
        )
    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": result.tool,
                        "semanticVersion": result.tool_version,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"
