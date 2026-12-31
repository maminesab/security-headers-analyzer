"""HTTP to HTTPS redirect analysis over a single, non-followed plain-HTTP response."""

from __future__ import annotations

from security_headers_analyzer.analyzers.common import fail, na, not_assessed, ok
from security_headers_analyzer.models import CheckResult, Confidence, ResponseSnapshot

RULES = ["HTTP_NOT_REDIRECTED_TO_HTTPS", "HTTP_REDIRECT_TEMPORARY", "HTTP_REDIRECT_INSECURE_TARGET"]
REDIRECT_CODES = {301, 302, 303, 307, 308}
TEMPORARY_CODES = {302, 303, 307}


def analyze_http_redirect(
    first: ResponseSnapshot | None, error: str | None = None
) -> list[CheckResult]:
    """*first* is the response to http://host/ with redirects NOT followed.

    A closed or filtered port 80 is not a weakness, so it is reported as not assessed.
    """
    if first is None:
        reason = error or "plain-HTTP endpoint was not probed"
        return [not_assessed(r, reason) for r in RULES]

    location = first.get("location")
    if first.status_code in REDIRECT_CODES and location:
        results = [ok(RULES[0], status=first.status_code, location=location)]
        if first.status_code in TEMPORARY_CODES:
            results.append(fail(RULES[1], status=first.status_code, location=location))
        else:
            results.append(ok(RULES[1], status=first.status_code))
        if location.strip().lower().startswith("http://"):
            results.append(fail(RULES[2], location=location))
        else:
            results.append(ok(RULES[2], location=location))
        return results

    confidence = Confidence.HIGH if first.status_code < 300 else Confidence.MEDIUM
    note = "port 80 answered without redirecting" + (
        " (3xx without a Location header)" if first.status_code in REDIRECT_CODES else ""
    )
    return [
        fail(RULES[0], status=first.status_code, confidence=confidence, note=note),
        na(RULES[1], "no redirect to assess"),
        na(RULES[2], "no redirect to assess"),
    ]
