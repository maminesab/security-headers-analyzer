"""Parse a saved raw HTTP response head so results can be analysed offline."""

from __future__ import annotations

from security_headers_analyzer.models import ResponseSnapshot


def parse_raw_headers(text: str, url: str) -> ResponseSnapshot:
    status = 200
    headers: list[tuple[str, str]] = []
    for index, line in enumerate(text.splitlines()):
        stripped = line.rstrip()
        if not stripped:
            if headers:
                break
            continue
        if index == 0 and stripped.upper().startswith("HTTP/"):
            parts = stripped.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
            continue
        if line[:1] in (" ", "\t") and headers:  # obsolete line folding
            name, value = headers[-1]
            headers[-1] = (name, f"{value} {stripped.strip()}")
            continue
        name, sep, value = stripped.partition(":")
        if sep and name.strip():
            headers.append((name.strip(), value.strip()))
    return ResponseSnapshot(url=url, status_code=status, headers=headers)
