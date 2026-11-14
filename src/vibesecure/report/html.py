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
# what vibeSecure hides from floorplan's page: its bottom question bar. assets/ask.js moves the question field into the top
# capsule and the answer into its own section first, so only the empty bar and floorplan's advice about its own server are hidden.
HIDE = "#ask, #ask-warn { display: none !important; }"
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
     "const cw = ext ? 88 : Math.max(w, 96 + Math.min(40, (deg.get(item) || 0) * 3)); children.push({ id: item, width: cw, height: cw + 72,"),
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

# vibeSecure's own look, laid over floorplan's variables (step 1 of the redesign: colour, type, canvas). It goes at the end of
# <head>, after floorplan's own styles, so a rule of the same weight wins. Colours follow Apple's system palette; every text
# colour here is at least 4.5:1 on its surface. The accent is for primary actions and the selected part only.
TOKENS_CSS = """
:root { --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", system-ui, sans-serif;  /* San Francisco on Apple devices; the embedded Inter, its nearest open face, everywhere else (Apple's licence does not let us ship SF) */
  --orb: radial-gradient(120% 120% at 50% 0%, #323234 0%, #1c1c1e 70%); --orb-edge: inset 0 1px 0 rgba(255, 255, 255, .1), 0 0 0 .5px rgba(255, 255, 255, .1), 0 14px 28px -14px rgba(0, 0, 0, .9);
  --bg: #000000; --bg-rgb: 0, 0, 0; --surface: #1c1c1e; --surface-hover: #2c2c2e; --raise: #2c2c2e; --raise-2: #3a3a3c;
  --text: #f2f2f7; --text-2: #c7c7cc; --text-3: #98989d; --text-4: #8e8e93;
  --accent: #0a84ff; --on: #0a84ff; --on-hover: #409cff; --on-text: #ffffff;
  --ok: #30d158; --sev-high: #ff453a; --sev-medium: #ff9f0a; --r-card: 22px; --r-panel: 26px; }
:root[data-theme="light"] { --orb: radial-gradient(120% 120% at 50% 0%, #ffffff 0%, #ffffff 55%, #f1f1f6 100%); --orb-edge: inset 0 1px 0 #ffffff, 0 0 0 .5px rgba(0, 0, 0, .08), 0 1px 2px rgba(0, 0, 0, .05), 0 14px 26px -14px rgba(0, 0, 0, .28);
  --bg: #f2f2f7; --bg-rgb: 242, 242, 247; --surface: #ffffff; --surface-hover: #ffffff; --raise: #e5e5ea; --raise-2: #d1d1d6;
  --text: #1c1c1e; --text-2: #48484a; --text-3: #636366; --text-4: #6c6c70;
  --accent: #0071e3; --on: #0071e3; --on-hover: #0077ed; --on-text: #ffffff;
  --ok: #248a3d; --sev-high: #d70015; --sev-medium: #b25000; }
html, body { font-size: 14px; }
#stage { background-image: none; }  /* a plain canvas: the dot grid sat behind every name */
#context h1 { font-size: 24px; font-weight: 700; letter-spacing: -.02em; line-height: 1.15; margin: 4px 0 6px; }
#context p { font-size: 13.5px; line-height: 1.45; }
#context .k { font-size: 12.5px; font-weight: 600; }
#context { max-width: min(420px, calc(100% - var(--pw) - 64px)); }
.node.sel .card { box-shadow: 0 0 0 2px var(--accent), 0 0 0 7px color-mix(in srgb, var(--accent) 16%, transparent), var(--shadow-lift); }
.node.sel .card.external { box-shadow: 0 0 0 2px var(--accent), 0 0 0 7px color-mix(in srgb, var(--accent) 16%, transparent); }
:focus-visible { outline-color: var(--accent); }
/* step 2: a part is an orb, a solid disc lit from above (content, so no glass), with its kind as a tinted glyph in the middle */
.card:not(.connector) { background: var(--orb); box-shadow: var(--orb-edge); }
.card.dir:not(.connector), .card.module:not(.connector) { background: var(--orb); }
.card.external { background: rgba(var(--ink), .035); box-shadow: inset 0 0 0 1px rgba(var(--ink), .1); }
.node:hover .card:not(.connector) { background: var(--orb); transform: scale(1.04); box-shadow: var(--orb-edge), var(--shadow-lift); }
.card:not(.connector) .ico { width: 34%; height: auto; aspect-ratio: 1 / 1; border-radius: 28%; background: color-mix(in srgb, var(--c) 16%, transparent); }
.card:not(.connector) .ico svg { width: 50%; height: 50%; }
.card:not(.connector) .foot { margin-top: 6px; min-height: 0; }
.card:not(.connector) .meta { font-size: 11px; background: none; padding: 0; color: var(--text-3); }
@media (prefers-reduced-motion: reduce) { .node:hover .card:not(.connector) { transform: none; } }
/* step 3: Liquid Glass on the floating controls only (the bar's three capsules, zoom, the card, the details sheet). Each is a
   translucent blur with a bright top edge and a rim that catches light; the canvas behind is a soft gradient so the glass has
   something to bend. The details sheet is thicker because it holds a lot of text. Reduce Transparency gets solid surfaces. */
:root { --bg: #1a1c22; --bg-rgb: 26, 28, 34; --surface: #2a2c33; --surface-hover: #33363e; --raise: #33363e; --raise-2: #3f424b;
  --canvas: radial-gradient(720px 520px at 8% 0%, rgba(10, 132, 255, .22), transparent 70%), radial-gradient(640px 480px at 62% -8%, rgba(191, 90, 242, .16), transparent 70%),
    radial-gradient(760px 560px at 100% 38%, rgba(255, 55, 95, .12), transparent 70%), radial-gradient(820px 600px at 18% 100%, rgba(100, 210, 255, .14), transparent 70%), #1a1c22;
  --orb: radial-gradient(120% 120% at 50% 0%, #4b4e59 0%, #2b2d35 72%);
  --glass: linear-gradient(180deg, rgba(255, 255, 255, .13), rgba(255, 255, 255, .055)); --glass-thick: rgba(34, 36, 43, .74);
  --glass-edge: inset 0 1px 0 rgba(255, 255, 255, .24), inset 0 0 0 1px rgba(255, 255, 255, .07), 0 18px 40px -18px rgba(0, 0, 0, .75);
  --rim: rgba(110, 150, 255, .6); --menu-solid: rgba(40, 42, 50, .96); }
:root[data-theme="light"] {
  /* soft colour in the canvas, as on an iOS wallpaper: clear glass over a plain white page shows nothing */
  --canvas: radial-gradient(720px 520px at 8% 0%, rgba(0, 113, 227, .26), transparent 70%), radial-gradient(640px 480px at 62% -8%, rgba(175, 82, 222, .2), transparent 70%),
    radial-gradient(760px 560px at 100% 38%, rgba(255, 55, 95, .15), transparent 70%), radial-gradient(820px 600px at 18% 100%, rgba(48, 176, 199, .2), transparent 70%),
    radial-gradient(700px 520px at 78% 108%, rgba(255, 159, 10, .14), transparent 70%), #f2f2f7;
  --glass: linear-gradient(180deg, rgba(255, 255, 255, .46), rgba(255, 255, 255, .2)); --glass-thick: rgba(255, 255, 255, .62);
  --glass-edge: inset 0 1px 1px rgba(255, 255, 255, .95), inset 0 -1px 1px rgba(255, 255, 255, .45), inset 0 0 14px rgba(255, 255, 255, .45), 0 0 0 .5px rgba(0, 0, 0, .08), 0 14px 34px -16px rgba(30, 40, 90, .35);
  --rim: rgba(90, 130, 255, .55); --menu-solid: rgba(255, 255, 255, .97); }
#stage { background: var(--canvas); }
header { background: none; }
#context::before { display: none; }
.glass, .hl, .hr, #search-btn, #search-btn:hover { background: var(--glass); backdrop-filter: blur(28px) saturate(1.8); -webkit-backdrop-filter: blur(28px) saturate(1.8); box-shadow: var(--glass-edge); }
#panel { background: var(--glass-thick); backdrop-filter: blur(40px) saturate(1.8); -webkit-backdrop-filter: blur(40px) saturate(1.8); box-shadow: var(--glass-edge); border-radius: 30px; }
.menu.glass { background: var(--menu-solid); }  /* a menu opens from inside a glass capsule, where a second blur cannot see the page */
.hl, .hr, #search-btn { position: relative; height: 44px; border-radius: 999px; }
.hl { justify-self: start; max-width: 100%; padding: 0 8px 0 14px; }
.hr { justify-self: end; padding: 0 4px; }
#search-btn { color: var(--text-2); }
#zoom button { width: 36px; height: 36px; }
#intro.glass { border-radius: 26px; }
.glass::after, .hl::after, .hr::after, #search-btn::after { content: ""; position: absolute; inset: 0; border-radius: inherit; padding: 1px; pointer-events: none;
  background: linear-gradient(135deg, rgba(255, 255, 255, .55), rgba(255, 255, 255, 0) 30%, rgba(255, 255, 255, 0) 68%, var(--rim));
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0); -webkit-mask-composite: xor; mask-composite: exclude; }
/* under each circle: its name on one line, then what it does in two (the file count is in the details sheet). Far out, only the name. */
.card:not(.connector) { --tl: 20px; }
svg.lod-mid .card:not(.connector) { --tl: 25px; }
.card:not(.connector) .title { display: block; white-space: nowrap; text-overflow: ellipsis; max-width: 200%; line-height: var(--tl); }
.card:not(.connector) .desc { display: -webkit-box; position: absolute; top: calc(100% + 8px + var(--tl) + 2px); left: 50%; transform: translateX(-50%); width: max-content; max-width: 190%;
  font-size: 12px; line-height: 1.3; max-height: none; text-align: center; color: var(--text-2); -webkit-line-clamp: 2 !important; text-shadow: 0 0 6px var(--bg), 0 0 2px var(--bg); }
svg.lod-mid .card:not(.connector) .desc { font-size: 15px; max-height: none; }
svg.lod-low .card:not(.connector) .desc, .card:not(.connector) .desc.empty { display: none; }
.card:not(.connector) .foot .meta { display: none; }
/* step 4: the details sheet as iOS grouped lists: each list is one inset rounded group with hairlines between rows, the
   numbers are tiles of the same material, and the one primary action (Open) is the only filled, coloured control. */
:root { --group: rgba(255, 255, 255, .07); --sep: rgba(255, 255, 255, .13); }
:root[data-theme="light"] { --group: rgba(255, 255, 255, .74); --sep: rgba(60, 60, 67, .16); }
#panel .sec { padding: 16px 16px 4px; }
#panel .sec:first-child { padding-top: 20px; }
#panel .sec h3 { margin: 0 4px 8px; font-size: 13px; font-weight: 600; color: var(--text-3); }
#panel .ph .kindlabel { font-size: 13px; font-weight: 600; }
#panel .pt { font-size: 22px; font-weight: 700; letter-spacing: -.02em; line-height: 1.2; }
#panel .pd { font-size: 14px; line-height: 1.5; }
#panel .pp, #panel .stats div { background: var(--group); border-radius: 16px; box-shadow: 0 0 0 .5px var(--sep); }
#panel .stats b { font-size: 20px; font-weight: 700; }
#panel .list { margin: 0; gap: 0; background: var(--group); border-radius: 18px; overflow: hidden; box-shadow: 0 0 0 .5px var(--sep); }
#panel .row { border-radius: 0; padding: 11px 14px; }
#panel .row + .row, #panel .row + .row:hover { background-image: linear-gradient(var(--sep), var(--sep)); background-size: calc(100% - 34px) 1px; background-position: right top; background-repeat: no-repeat; }
#panel .row .rn { font-size: 14.5px; font-weight: 600; }
#panel .row .rd { font-size: 13px; color: var(--text-2); }
#panel .more { padding: 9px 14px; color: var(--text-3); }
#panel .actions .btn { height: 38px; padding: 0 16px; font-weight: 600; }
#panel .actions .btn:first-child { background: var(--accent); color: #ffffff; }
#panel .actions .btn:first-child:hover { background: var(--on-hover); }
@media (prefers-reduced-transparency: reduce) {
  .glass, .hl, .hr, #search-btn, #search-btn:hover, #panel { background: var(--surface); backdrop-filter: none; -webkit-backdrop-filter: none; }
}
"""


def build_html(view: dict[str, Any], name: str) -> str:
    """`view`: the map with findings and review state laid on it (report/map_view.py). `name`: the scanned folder's name."""
    return page_from_graph(build_graph(view), name)


def page_from_graph(graph: dict[str, Any], name: str) -> str:
    """The page for a graph already in floorplan's format (`l1/fpscan/build.py` makes one). `name`: the scanned folder's name."""
    ui = "\n".join(f"<script>/* ui/{n} */\n{_script(_text('ui', n))}</script>" for n in ("10-glossary.js",))  # 20-health.js stays in the folder, unused: findings belong to the reviewer section
    # our own card replaces floorplan's "Start here" tour (ui/40-tour.js stays in the folder, unused)
    intro = resources.files("vibesecure.report").joinpath("assets", "intro.js").read_text(encoding="utf-8")
    ui += f"\n<script>/* intro.js (vibeSecure's own) */\n{_script(intro)}</script>"
    # one capsule for Search and Ask, and the answer as its own section (before glass.js, which finds the capsule)
    ask = resources.files("vibesecure.report").joinpath("assets", "ask.js").read_text(encoding="utf-8")
    ui += f"\n<script>/* ask.js (vibeSecure's own) */\n{_script(ask)}</script>"
    # refraction for the glass controls, ported from nikdelvin/liquid-glass (MIT; notice in the file and in THIRD_PARTY.md)
    glass = resources.files("vibesecure.report").joinpath("assets", "glass.js").read_text(encoding="utf-8")
    ui += f"\n<script>/* glass.js */\n{_script(glass)}</script>"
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
    page = page.replace("let mem = 'auto';", "let mem = 'light';")  # light by default (the user, 2026-11-14: "keep it light not dark"); dark stays fully styled
    page = page.replace('alt="Floorplan" title="Floorplan"', f'alt="{escape(name)}" title="{escape(name)}"')
    for old, new in CIRCLES:
        if old not in page:
            raise ValueError(f"floorplan's viewer changed: cannot draw circles ({old[:60]!r} not found)")
        page = page.replace(old, new)
    head = f'<meta name="{PAGE_MARK_NAME}" content="{PAGE_MARK}">\n<meta http-equiv="Content-Security-Policy" content="{CSP}">\n<style>{HIDE}{CIRCLE_CSS}</style>\n'
    if "</head>" not in page:
        raise ValueError("floorplan's viewer changed: no </head> to put our styles before")
    page = page.replace("</head>", f"<style>{TOKENS_CSS}</style>\n</head>", 1)
    return page.replace("<head>\n", "<head>\n" + head, 1)


def write_graph_html(path: Path, graph: dict[str, Any], name: str) -> Path:
    path.write_text(page_from_graph(graph, name), encoding="utf-8")
    return path


def write_html(path: Path, view: dict[str, Any], name: str) -> Path:
    path.write_text(build_html(view, name), encoding="utf-8")
    return path
