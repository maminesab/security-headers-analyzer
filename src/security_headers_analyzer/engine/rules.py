"""Rules as data: every rule lives in YAML with a stable ID, rationale and references."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

import yaml
from pydantic import BaseModel, Field

from security_headers_analyzer.models import Confidence, Severity


class RuleMeta(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence = Confidence.HIGH
    rationale: str
    impact: str
    recommendation: str
    fixes: dict[str, str] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)


RULE_FILES = ("headers.yaml", "csp.yaml", "cookies.yaml", "redirects.yaml", "consistency.yaml")


@lru_cache(maxsize=1)
def load_rules() -> dict[str, RuleMeta]:
    rules: dict[str, RuleMeta] = {}
    base = resources.files("security_headers_analyzer.rules")
    for name in RULE_FILES:
        data = yaml.safe_load(base.joinpath(name).read_text(encoding="utf-8"))
        for raw in data["rules"]:
            rule = RuleMeta(**raw)
            if rule.id in rules:
                raise ValueError(f"duplicate rule id: {rule.id}")
            rules[rule.id] = rule
    return rules


def get_rule(rule_id: str) -> RuleMeta:
    try:
        return load_rules()[rule_id]
    except KeyError as exc:
        raise KeyError(f"unknown rule id: {rule_id}") from exc
