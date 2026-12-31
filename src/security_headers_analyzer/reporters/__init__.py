from __future__ import annotations

from collections.abc import Callable

from security_headers_analyzer.models import ScanResult
from security_headers_analyzer.reporters.csv_report import render_csv
from security_headers_analyzer.reporters.html import render_html
from security_headers_analyzer.reporters.json_report import render_json
from security_headers_analyzer.reporters.markdown import render_markdown
from security_headers_analyzer.reporters.sarif import render_sarif
from security_headers_analyzer.reporters.text import render_text

RENDERERS: dict[str, Callable[[ScanResult], str]] = {
    "text": render_text,
    "json": render_json,
    "markdown": render_markdown,
    "html": render_html,
    "sarif": render_sarif,
    "csv": render_csv,
}
