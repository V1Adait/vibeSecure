"""graph.html: the atom graph as one self-contained page you open in a browser.

No server and no network: the d3 modules (assets/d3.bundle.js, see THIRD_PARTY.md), the page script
and the data are all inside the file. The data comes from a repository we do not trust, so it is
embedded as JSON with `<`, `>` and `&` escaped (it can never close the script tag), the page puts it
on screen with textContent only, and a Content-Security-Policy meta tag blocks every request and
every script except the page's own.
"""

import json
import re
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

from vibesecure.graph.atoms import AtomGraph
from vibesecure.report.summary import empty_facts, fixed_wording, page_summary

HTML_FILE = "graph.html"
_SLOT = re.compile(r"\{\{(\w+)\}\}")


def _asset(name: str) -> str:
    return resources.files("vibesecure.report").joinpath("assets", name).read_text(encoding="utf-8")


def embed_json(graph: AtomGraph | dict[str, Any]) -> str:
    """The graph (or the overview summary) as JSON that is safe inside a <script> element."""
    data = graph if isinstance(graph, dict) else graph.model_dump(mode="json")
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def build_html(graph: AtomGraph, name: str, summary: dict[str, Any] | None = None) -> str:
    """`name` is the scanned folder's name (not its full path). `summary` is the overview (report/summary.py);
    without one the overview shows fixed wording and no findings."""
    if summary is None:
        facts = empty_facts(name)
        summary = page_summary(facts, fixed_wording(facts), "fixed wording")
    parts = {
        "TITLE": escape(f"vibeSecure graph: {name}"), "NAME": escape(name), "CSS": _asset("viewer.css"),
        "D3": _asset("d3.bundle.js"), "VIEWER": _asset("viewer.js"), "DATA": embed_json(graph),
        "SUMMARY": embed_json(summary), "SUMMARY_CSS": _asset("summary.css"), "SUMMARY_JS": _asset("summary.js"),
    }  # fmt: skip
    # One pass, so text inside the data or the name that looks like a slot is never filled in.
    return _SLOT.sub(lambda m: parts.get(m.group(1), m.group(0)), _asset("template.html"))


def write_html(path: Path, graph: AtomGraph, name: str, summary: dict[str, Any] | None = None) -> Path:
    path.write_text(build_html(graph, name, summary), encoding="utf-8")
    return path
