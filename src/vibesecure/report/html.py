"""graph.html: the map as one self-contained page you open in a browser.

The page is floorplan's viewer (https://github.com/haydenschmitty/floorplan, MIT, Copyright (c) 2026 Hayden Smith),
copied into report/assets/floorplan/ with its layout engine (elkjs, EPL-2.0, unmodified) and fonts (Inter and
JetBrains Mono, OFL); licences are in THIRD_PARTY.md. Our map is turned into floorplan's graph format first
(report/floorplan_graph.py).

No server and no network: the viewer, the layout engine, the fonts and the data are all inside the file. The data comes
from a repository we do not trust, so it is embedded as JSON with `<`, `>` and `&` escaped (it can never close the
script tag), the viewer puts it on screen as text, and a Content-Security-Policy meta tag blocks every request and
every script except the page's own.
"""

import base64
import json
import re
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

from vibesecure.report.floorplan_graph import build_graph

HTML_FILE = "graph.html"
ASSETS = ("assets", "floorplan")
# stamped in the first bytes of every page we write, so the app can tell a page of this kind from an older engine's
PAGE_MARK_NAME = "vibesecure-page"
PAGE_MARK = "floorplan-1"
CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'"
# what vibeSecure hides from floorplan's page: its question bar needs floorplan's own server (the app has its own chat)
HIDE = "#ask, #ask-form, #ask-sheet { display: none !important; }"
FONTS = (
    ("Inter", "inter", "latin-ext", "U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF"),
    ("Inter", "inter", "latin", "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD"),
    ("JetBrains Mono", "jetbrains-mono", "latin-ext", "U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF"),
    ("JetBrains Mono", "jetbrains-mono", "latin", "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD"),
)  # fmt: skip


def _file(*parts: str) -> Any:
    node = resources.files("vibesecure.report")
    for p in (*ASSETS, *parts):
        node = node.joinpath(p)
    return node


def _text(*parts: str) -> str:
    return _file(*parts).read_text(encoding="utf-8")


def _script(text: str) -> str:
    return re.sub(r"</script", r"<\\/script", text, flags=re.I)


def embed_json(data: dict[str, Any]) -> str:
    """The data as JSON that is safe inside a <script> element."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _mark() -> str:
    svg = resources.files("vibesecure.report").joinpath("assets", "mark.svg").read_bytes()
    return "data:image/svg+xml;base64," + base64.b64encode(svg).decode("ascii")


def _fonts() -> str:
    out = []
    for family, file, subset, ranges in FONTS:
        data = base64.b64encode(_file("vendor", "fonts", f"{file}-{subset}-wght-normal.woff2").read_bytes()).decode("ascii")
        out.append(f'@font-face{{font-family:"{family}";font-style:normal;font-display:swap;font-weight:100 900;unicode-range:{ranges};src:url(data:font/woff2;base64,{data}) format("woff2")}}')
    return "\n".join(out)


# floorplan draws a card for every part; vibeSecure draws a circle. Each edit is exact text from viewer.html, so a viewer that changed fails loudly.
CIRCLES: tuple[tuple[str, str], ...] = (
    ("const SIZES = { node: [300, 128], dir: [272, 110], file: [284, 110], module: [284, 110], route: [300, 128], symbol: [260, 100] };",
     "const SIZES = { node: [132, 132], dir: [120, 120], file: [112, 112], module: [112, 112], route: [124, 124], symbol: [104, 104] };"),
    ("children.push({ id: item, width: w, height: Math.max(hh + cardExtraH(item) + (answerNote(item) ? NOTE_H : 0), (deg.get(item) || 0) * 7 + 28),",
     "const cw = ext ? 88 : Math.max(w, 96 + Math.min(40, (deg.get(item) || 0) * 3)); children.push({ id: item, width: cw, height: cw + 54,"),
    ("    const pts = [s.startPoint, ...(s.bendPoints || []), s.endPoint];",
     """    const onCircle = (pt, id) => { const c = res.children.find((x) => x.id === id); if (!c) return pt; const cx = c.x + c.width / 2, cy = c.y + c.width / 2, r = c.width / 2, dy = pt.y - cy;
      if (Math.abs(dy) >= r || Math.abs(pt.x - cx) < r * 0.6) return pt; const dx = Math.sqrt(r * r - dy * dy); return { x: pt.x < cx ? cx - dx : cx + dx, y: pt.y }; };
    s.startPoint = onCircle(s.startPoint, e.a); s.endPoint = onCircle(s.endPoint, e.b);
    const pts = [s.startPoint, ...(s.bendPoints || []), s.endPoint];"""),
)  # fmt: skip
CIRCLE_CSS = """
/* a part is a circle (the content layer: a plain, solid surface, no glass) and its name sits under it at a readable size */
.card:not(.connector) { height: auto; aspect-ratio: 1 / 1; overflow: visible; border-radius: 50%; padding: 10%; align-items: center; justify-content: center; text-align: center; gap: 6px; }
.card:not(.connector) .head { flex-direction: column; gap: 6px; }
.card:not(.connector) .title { position: absolute; top: calc(100% + 8px); left: 50%; transform: translateX(-50%); width: max-content; max-width: 150%; flex: none;
  font-size: 14px; line-height: 1.25; font-weight: 600; text-align: center; white-space: normal; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;
  color: var(--text); text-shadow: 0 0 6px var(--bg), 0 0 2px var(--bg); }
svg.lod-low .card:not(.connector) .title { font-size: 30px; }
svg.lod-mid .card:not(.connector) .title { font-size: 18px; }
.card:not(.connector) .desc { display: none; }
.card:not(.connector) .foot, .card:not(.connector) .anote { justify-content: center; }
.card.external { border-radius: 50%; }
/* what is not on the path you picked stays readable: names keep 4.5:1 (floorplan fades them to 28%) */
svg.dim .node:not(.hl) .card:not(.connector) > * { opacity: .62; }
"""


def build_html(view: dict[str, Any], name: str) -> str:
    """`view`: the map with findings and review state laid on it (report/map_view.py). `name`: the scanned folder's name."""
    return page_from_graph(build_graph(view), name)


def page_from_graph(graph: dict[str, Any], name: str) -> str:
    """The page for a graph already in floorplan's format (`l1/fpscan/build.py` makes one). `name`: the scanned folder's name."""
    ui = "\n".join(f"<script>/* ui/{n} */\n{_script(_text('ui', n))}</script>" for n in ("10-glossary.js", "20-health.js", "40-tour.js"))
    mark = _mark()
    page = _text("viewer.html")
    # one pass of plain replacements, each given a function so text inside the data is never read as a slot or a group reference
    steps = [
        ("/*__GRAPH_QUERY__*/", _script(_text("graph-query.js"))),
        ("<!--__ELK_SCRIPT__-->", f"<script>{_script(_text('vendor', 'elk.bundled.js'))}</script>"),
        ("/*__FONTS__*/", _fonts()),
        ("/*__FLOORPLAN_DATA__*/null", embed_json(graph)),
        ("__FLOORPLAN_TITLE__", escape(f"{name} map")),
        ("__FLOORPLAN_LOGO__", mark),
        ("__FLOORPLAN_FAVICON__", mark),
        ("<!--__UI_EXTENSIONS__-->", ui),
    ]
    for slot, value in steps:
        page = page.replace(slot, value)
    page = page.replace("let mem = 'auto';", "let mem = 'light';")  # white by default; the page's own theme button still switches
    page = page.replace('alt="Floorplan" title="Floorplan"', f'alt="{escape(name)}" title="{escape(name)}"')
    for old, new in CIRCLES:
        if old not in page:
            raise ValueError(f"floorplan's viewer changed: cannot draw circles ({old[:60]!r} not found)")
        page = page.replace(old, new)
    head = f'<meta name="{PAGE_MARK_NAME}" content="{PAGE_MARK}">\n<meta http-equiv="Content-Security-Policy" content="{CSP}">\n<style>{HIDE}{CIRCLE_CSS}</style>\n'
    return page.replace("<head>\n", "<head>\n" + head, 1)


def write_graph_html(path: Path, graph: dict[str, Any], name: str) -> Path:
    path.write_text(page_from_graph(graph, name), encoding="utf-8")
    return path


def write_html(path: Path, view: dict[str, Any], name: str) -> Path:
    path.write_text(build_html(view, name), encoding="utf-8")
    return path
