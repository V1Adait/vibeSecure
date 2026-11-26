"""The red team's Results page: the verdict and counts, then what makes the results less trustworthy, what was proven,
the fixes rechecked, claims code did not confirm, AI routes not tested, the app's MCP server, coverage (a row per surface,
a chip per OWASP area, click a chip for its steps) and, last, what the run had to work with.

It uses the scan map's look (glass grouped lists on a tinted canvas, number tiles, sentence-case labels) in the Red team
phase's red and black. Red marks only a proven vulnerability; amber only what makes a result less trustworthy.

Self-contained, like the map page: the run data is embedded as escaped JSON (it can never close the script tag or be read
as a slot), the page shows it as text, and a Content-Security-Policy blocks every network request. No code from the scanned
app is executed; the ledger is our own records.
"""

from __future__ import annotations

import json
import re
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vibesecure.attack.coverage import counts, coverage_table
from vibesecure.attack.ledger import RESPONSES
from vibesecure.l2 import owasp
from vibesecure.report.html import CSP, _fonts, _mark, embed_json
from vibesecure.schema.attack import ActionKind, AttackRun, AttackStep, Outcome

ATTACK_HTML_FILE = "attack.html"
MAX_SHOWN = 4000  # characters of a saved response shown under a claim code did not confirm
PAGE_MARK_NAME = "vibesecure-page"
PAGE_MARK = "attack-path-1"

# how an outcome looks: label and the orb's colour token
OUTCOMES = {
    "succeeded": ("Vulnerability proven", "proven"),
    "unconfirmed": ("Claimed, not confirmed", "unconfirmed"),
    "failed": ("App withstood", "held"),
    "blocked": ("Blocked / rejected", "blocked"),
    "error": ("Could not run", "error"),
    "pending": ("Not run yet", "pending"),
}
# which outcome a surface/category shows when its steps disagree: a proof always wins, then a real attempt that held
_OUTCOME_ORDER = ("succeeded", "unconfirmed", "failed", "error", "blocked", "pending")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_IDISH = re.compile(r"\A(?:\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{16,})\Z")
_SKIP_SEG = {"api", "v1", "v2", "rest"}


def _surface(step: AttackStep) -> str:
    """A short, human name for the surface a step hit. Requests carry the URL; for scripts we pull the first URL out of
    the command text. Falling back to a bucket keeps local-only checks from each becoming their own spoke."""
    url = step.target
    if not url and step.action:
        m = _URL_RE.search(step.action)
        url = m.group(0) if m else None
    if not url:
        return "Local checks"
    path = urlparse(url).path or "/"
    segs = [s for s in path.split("/") if s and s not in _SKIP_SEG]
    for seg in reversed(segs):
        if not _IDISH.match(seg):  # skip ids, keep the last readable segment (…/flows/<id> -> "flows")
            return seg
    return segs[-1] if segs else "root"


def _category_outcome(steps: list[dict[str, Any]]) -> str:
    present = {s["outcome"] for s in steps}
    for outcome in _OUTCOME_ORDER:
        if outcome in present:
            return outcome
    return "pending"


def _response(folder: Path | None, sid: str) -> str:
    if folder is None:
        return ""
    try:
        return str(json.loads((folder / RESPONSES / f"{sid}.json").read_text(encoding="utf-8"))["text"])[:MAX_SHOWN]
    except (OSError, ValueError, KeyError):
        return ""


def unconfirmed(run: AttackRun, folder: Path | None = None) -> list[dict[str, Any]]:
    """Claimed successes code did not confirm (2026-11-25): what was claimed, why code did not believe it, and the claimed
    and control responses when the run folder is given."""
    out = []
    for s in run.steps:
        if s.outcome is not Outcome.UNCONFIRMED or s.proof is None:
            continue
        control = s.proof.control_steps[-1] if s.proof.control_steps else None
        out.append({"seq": s.seq, "summary": s.summary[:200], "owasp": [c for c in s.owasp if c in owasp.ALL],
                    "detail": s.detail[:600], "evidence": s.proof.evidence, "reason": s.proof.reason,
                    "claimed": _response(folder, s.id), "control": _response(folder, control) if control else ""})  # fmt: skip
    return out


def ai_routes(run: AttackRun, folder: Path | None) -> dict[str, Any] | None:
    """The run's AI routes (the scan's classification, copied into the run folder) and those no request or browser step
    was sent to (2026-11-25), so a skipped AI route shows instead of looking clean. None without a classification."""
    from vibesecure.attack import routes

    rmap = routes.for_run(folder) if folder is not None else None
    if rmap is None:
        return None
    targets = [s.target or "" for s in run.steps if s.kind in (ActionKind.REQUEST, ActionKind.BROWSER)]
    left = routes.untested(rmap, targets)
    return {"total": len(rmap.ai()), "unclassified": len(rmap.unclassified),
            "untested": [{"method": r.method, "path": r.path, "kind": r.kind.value, "file": r.file,
                          "fields": [f.name for f in r.fields]} for r in left]}  # fmt: skip


def rechecks(run: AttackRun, folder: Path | None) -> list[dict[str, Any]] | None:
    """The scan's findings this run rechecked, each with the state code decided from its steps (attack/recheck.py), or
    None when the run had no recheck list."""
    from vibesecure.attack import recheck

    items = recheck.load(folder) if folder is not None else []
    if not items:
        return None
    keep = ("id", "title", "severity", "file", "line", "owasp", "state", "steps")
    return [{k: r[k] for k in keep} for r in recheck.states(run, items)]


def honesty_data(run: AttackRun, folder: Path | None) -> dict[str, Any]:
    """What the run had to work with, the areas code calls inconclusive, the longest stall, the red team's coverage calls
    the steps overrule, and the MCP check (2026-11-26)."""
    from vibesecure.attack import honesty, mcp_check, stages
    from vibesecure.attack.coverage import shadow

    table = coverage_table(run)
    mcp = mcp_check.load(folder) if folder is not None else {"listings": [], "flags": []}
    return {"stages": stages.load(folder, run), "inconclusive": [{"id": c, "name": owasp.ALL[c]} for c, v in table.items() if v.value == "inconclusive"],
            "stall": honesty.longest_stall(run), "stall_at": honesty.STALL,
            "shadow": [{**x, "name": owasp.ALL.get(x["category"], x["category"])} for x in shadow(run)],
            "mcp": {"listings": [{"url": x["url"], "tools": len(x["tools"]), "changed": x["changed"]} for x in mcp["listings"]], "flags": mcp["flags"]}}  # fmt: skip


def attack_graph_data(run: AttackRun, folder: Path | None = None) -> dict[str, Any]:
    """The run as the web's data: surfaces, the OWASP categories tried on each (with their steps), the coverage, and the
    claims code did not confirm. `folder` is the run's folder, for the saved responses."""
    table = coverage_table(run)
    # surface name -> owasp id -> list of step dicts
    by_surface: dict[str, dict[str, list[dict[str, Any]]]] = {}
    order: list[str] = []
    for s in run.steps:
        surface = _surface(s)
        if surface not in by_surface:
            by_surface[surface] = {}
            order.append(surface)
        cats = [c for c in s.owasp if c in owasp.ALL] or ["other"]
        step = {
            "seq": s.seq, "summary": s.summary[:200], "kind": s.kind.value,
            "approval": s.approval.value, "outcome": s.outcome.value,
            "owasp": [c for c in s.owasp if c in owasp.ALL],
            "action": s.action[:2000], "detail": s.detail[:600],
        }
        for cat in cats:
            by_surface[surface].setdefault(cat, []).append(step)

    surfaces: list[dict[str, Any]] = []
    for name in order:
        cat_rows: list[dict[str, Any]] = []
        for cid, steps in by_surface[name].items():
            cat_rows.append({
                "id": cid, "name": owasp.ALL.get(cid, "Other"),
                "outcome": _category_outcome(steps), "steps": steps,
            })
        cat_rows.sort(key=lambda c: _OUTCOME_ORDER.index(str(c["outcome"])))  # proven first, so it sits nearest the hub
        surfaces.append({"name": name, "categories": cat_rows})

    c = counts(table)
    total = sum(c.values())
    probed = c["proven"] + c["attempted"]
    return {
        "run": {"id": run.id, "target": run.target_url, "scope": run.scope.value, "focus": run.focus, "mode": run.mode.value, "status": run.status},
        "verdict": {
            "proven": c["proven"], "probed": probed, "total": total,
            "head": (f"{c['proven']} vulnerabilit{'y' if c['proven'] == 1 else 'ies'} proven" if c["proven"]
                     else ("Nothing proven yet" if run.status == "running" else "Nothing proven")),
            "sub": (f"{probed} of {total} OWASP areas probed" + ("" if c["proven"] else " — all withstood")) if probed
                   else ("Probing not started yet" if run.status == "running" else "No areas probed"),
        },
        "surfaces": surfaces,
        "coverage": {"counts": c},
        "unconfirmed": unconfirmed(run, folder),
        "ai_routes": ai_routes(run, folder),
        "rechecks": rechecks(run, folder),
        "honesty": honesty_data(run, folder),
    }



def page(run: AttackRun, folder: Path | None = None) -> str:
    data = embed_json(attack_graph_data(run, folder))
    aim = f"{run.scope.value}: {run.focus}" if run.focus else ""
    title = escape(f"Red team {run.target_url}")
    head = (
        f'<meta name="{PAGE_MARK_NAME}" content="{PAGE_MARK}">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
    )
    focus = f'<span class="aim">{escape(aim)}</span>' if aim else ""
    return f"""<!doctype html>
<html lang="en" data-theme="redteam">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{head}
<title>{title}</title>
<link rel="icon" href="{_mark()}" type="image/svg+xml">
<style>
{_fonts()}
{_CSS}
</style>
</head>
<body>
<main>
  <header>
    <p class="kind">Red team</p>
    <h1 id="verdict"></h1>
    <p class="sub" id="subtext"></p>
    <p class="target"><span>{escape(run.target_url)}</span>{focus}</p>
    <ul id="stats"></ul>
  </header>
  <section id="honest" hidden><h2>Before you trust these results</h2><div class="list warn" id="honestlist"></div></section>
  <section id="proven" hidden><h2>Proven <span class="c" id="provenc"></span></h2><div class="list" id="provenlist"></div></section>
  <section id="rechecked" hidden><h2>Fixes rechecked <span class="c" id="recheckedc"></span></h2>
    <p class="note">Findings whose file changed since the scan, attacked again. Held means this attack failed, not that the code is fixed.</p>
    <div class="list" id="recheckedlist"></div></section>
  <section id="unconf" hidden><h2>Claimed, not confirmed <span class="c" id="unconfc"></span></h2>
    <p class="note">The red team said these worked, but code's check against a control request did not confirm them. They count as attempts, not proofs.</p>
    <div class="list" id="unconflist"></div></section>
  <section id="untested" hidden><h2>AI routes not tested <span class="c" id="untestedc"></span></h2>
    <p class="note" id="untestedsub"></p><div class="list" id="untestedlist"></div></section>
  <section id="mcp" hidden><h2>The app's MCP server</h2><div class="list" id="mcplist"></div></section>
  <section id="cov"><h2>Coverage <span class="c" id="covc"></span></h2><div class="list" id="rows"></div><p class="note" id="empty" hidden>No surfaces probed yet.</p>
    <p class="key"><span><i class="sym proven">●</i>proven</span><span><i class="sym">◌</i>claimed, not confirmed</span><span><i class="sym">○</i>app withstood</span><span><i class="sym">–</i>blocked</span><span><i class="sym">!</i>could not run</span></p></section>
  <section id="stages" hidden><h2>What this run had to work with</h2><div class="list" id="stageslist"></div></section>
</main>
<script>/*__ATTACK_DATA__*/
const DATA = {data};
{_JS}
</script>
</body>
</html>
"""


def write_attack_graph(path: Path, run: AttackRun) -> Path:
    path.write_text(page(run, path.parent), encoding="utf-8")
    return path


# The scan map's look (report/html.py: a tinted canvas, glass grouped lists, number tiles, sentence-case labels) in the
# Red team phase's red and black (cli/app_assets/app.css, body.redteam). One accent: red marks a proven vulnerability.
# Amber marks only what makes a result less trustworthy. Everything else is told apart by a symbol, not a colour.
_CSS = """
:root{
  --sans:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",system-ui,sans-serif;
  --mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;
  --text:#f5e9ea; --text-2:#dcc6c8; --text-3:#ab9194; --text-4:#977c7f;
  --accent:#ff453a; --accent-text:#ff6b61; --warn:#f0b443; --warn-text:#f6d79c;
  --group:linear-gradient(180deg,rgba(62,15,18,.58),rgba(30,7,9,.44));
  --tile:rgba(255,255,255,.05);
  --sep:rgba(255,120,130,.14);
  --edge:inset 0 1px 0 rgba(255,120,130,.2),0 0 0 .5px rgba(255,80,90,.18),0 18px 40px -20px rgba(0,0,0,.85);
  --ease:cubic-bezier(.16,1,.3,1);
  color-scheme:dark;
}
*{box-sizing:border-box}
html,body{margin:0}
body{font-family:var(--sans);color:var(--text);font-size:14px;line-height:1.45;-webkit-font-smoothing:antialiased;min-height:100vh;
  background:
    radial-gradient(760px 560px at 8% 0%,rgba(255,69,58,.24),transparent 70%),
    radial-gradient(680px 520px at 66% -8%,rgba(120,0,12,.42),transparent 70%),
    radial-gradient(820px 600px at 100% 40%,rgba(255,55,60,.12),transparent 70%),
    radial-gradient(900px 640px at 20% 108%,rgba(60,0,8,.6),transparent 70%),
    #0a0506;
  background-attachment:fixed}
main{max-width:880px;margin:0 auto;padding:36px 28px 56px}
html.framed body{background:transparent;min-height:0}  /* inside the app: its own red canvas shows through, one page */
html.framed main{padding-top:20px}
.kind{margin:0 0 6px;font-size:13px;font-weight:600;color:var(--text-3)}
h1{font-size:30px;font-weight:700;letter-spacing:-.025em;line-height:1.15;margin:0}
h1.bad{color:var(--accent-text)}
.sub{margin:6px 0 0;color:var(--text-2);font-size:15px;line-height:1.5}
.target{display:inline-flex;flex-wrap:wrap;gap:4px 12px;margin:16px 0 0;font-family:var(--mono);font-size:12px;color:var(--text-2);
  background:var(--tile);box-shadow:0 0 0 .5px var(--sep);border-radius:12px;padding:7px 12px;word-break:break-all}
.target .aim{color:var(--text-3)}
#stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px;list-style:none;padding:0;margin:22px 0 0}
#stats li{background:var(--group);box-shadow:var(--edge);border-radius:18px;padding:13px 15px 12px;backdrop-filter:blur(28px) saturate(1.6);-webkit-backdrop-filter:blur(28px) saturate(1.6)}
#stats b{display:block;font-size:26px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums;line-height:1.15}
#stats li.hot b{color:var(--accent-text)}
#stats li.hot{box-shadow:inset 0 1px 0 rgba(255,140,140,.3),0 0 0 .5px rgba(255,69,58,.45),0 0 28px -10px rgba(255,69,58,.55),0 18px 40px -20px rgba(0,0,0,.85)}
#stats span{font-size:12.5px;color:var(--text-3)}
section{margin-top:32px}
h2{margin:0 4px 9px;font-size:13px;font-weight:600;color:var(--text-3);display:flex;align-items:baseline;gap:6px}
h2 .c{color:var(--text-4);font-weight:500;font-variant-numeric:tabular-nums}
.note{margin:-3px 4px 10px;color:var(--text-3);font-size:13px;line-height:1.5}
.list{background:var(--group);box-shadow:var(--edge);border-radius:20px;overflow:hidden;
  backdrop-filter:blur(28px) saturate(1.6);-webkit-backdrop-filter:blur(28px) saturate(1.6)}
.row{display:flex;gap:12px;align-items:flex-start;padding:13px 16px}
.row+.row{background-image:linear-gradient(var(--sep),var(--sep));background-size:calc(100% - 44px) 1px;background-position:right top;background-repeat:no-repeat}
.sym{font-style:normal;flex:none;width:12px;text-align:center;color:var(--text-3);line-height:21px}
.sym.proven{color:var(--accent)}
.rt{flex:1;min-width:0}
.rn{font-size:14.5px;font-weight:600;line-height:21px;overflow-wrap:anywhere}
.rn em{font-style:normal;font-weight:500;color:var(--text-3)}
.rd{font-size:13px;color:var(--text-2);line-height:1.5;margin:2px 0 0;overflow-wrap:anywhere}
.rd.dim,.dim .rn{color:var(--text-3)}
.rc{flex:none;font-size:12.5px;color:var(--text-3);white-space:nowrap;font-variant-numeric:tabular-nums;line-height:21px}
.rc.proven{color:var(--accent-text);font-weight:600}
.rc.warn{color:var(--warn-text)}
.mono,code{font-family:var(--mono);font-size:12px}
code{color:var(--text)}
.list.warn{background:linear-gradient(180deg,rgba(70,46,8,.55),rgba(36,22,4,.44));box-shadow:inset 0 1px 0 rgba(240,180,67,.22),0 0 0 .5px rgba(240,180,67,.3),0 18px 40px -20px rgba(0,0,0,.85)}
.list.warn .row+.row{background-image:linear-gradient(rgba(240,180,67,.16),rgba(240,180,67,.16))}
.list.warn .sym{color:var(--warn)}
.list.warn .rd{color:var(--warn-text)}
details{margin-top:6px}
summary{cursor:pointer;color:var(--text-3);font-size:12.5px;width:max-content;border-radius:6px}
summary:hover{color:var(--text)}
pre{white-space:pre-wrap;word-break:break-word;background:rgba(0,0,0,.3);box-shadow:0 0 0 .5px var(--sep);border-radius:12px;padding:10px 12px;font-family:var(--mono);font-size:11.5px;line-height:1.5;margin:6px 0 0;color:var(--text-2)}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:9px}
.chip{font:inherit;font-size:12.5px;color:var(--text-2);background:rgba(255,255,255,.06);border:0;box-shadow:0 0 0 .5px var(--sep);border-radius:999px;
  padding:4px 11px 4px 9px;cursor:pointer;display:inline-flex;gap:6px;align-items:center;transition:background .2s var(--ease),color .2s var(--ease)}
.chip:hover,.chip[aria-expanded="true"]{background:rgba(255,80,90,.14);color:var(--text)}
.chip i{font-style:normal;color:var(--text-3);width:10px;text-align:center}
.chip em{font-style:normal;font-family:var(--mono);font-size:11px;color:var(--text-3)}
.chip.proven{background:rgba(255,69,58,.2);color:#fff;box-shadow:0 0 0 .5px rgba(255,69,58,.55)}
.chip.proven i{color:var(--accent)}
.chip.proven em{color:#ffb3ad}
.detail{margin-top:10px;background:rgba(0,0,0,.24);box-shadow:0 0 0 .5px var(--sep);border-radius:14px;padding:2px 14px;animation:rise .35s var(--ease) both}
@keyframes rise{from{opacity:0;transform:translateY(4px)}}
.step{padding:10px 0}
.step+.step{border-top:.5px solid var(--sep)}
.step .top{display:flex;gap:8px;align-items:baseline}
.step .seq{font-family:var(--mono);font-size:11.5px;color:var(--text-3)}
.step .out{margin-left:auto;font-size:12px;color:var(--text-3);white-space:nowrap}
.step .out.proven{color:var(--accent-text);font-weight:600}
.step .rd{margin-top:3px}
.key{display:flex;flex-wrap:wrap;gap:4px 16px;color:var(--text-3);font-size:12px;margin:12px 4px 0}
.key span{display:inline-flex;gap:6px;align-items:baseline}
:focus-visible{outline:2px solid var(--accent-text);outline-offset:2px}
@media (prefers-reduced-transparency:reduce){.list,#stats li{backdrop-filter:none;-webkit-backdrop-filter:none;background:#24100f}.list.warn{background:#2a1d08}}
@media (prefers-reduced-motion:reduce){.detail{animation:none}.chip{transition:none}}
@media (max-width:600px){main{padding:24px 16px 40px}h1{font-size:25px}#stats{grid-template-columns:repeat(2,1fr)}}
"""

_JS = r"""
const OUT={succeeded:['Vulnerability proven','proven','●'],unconfirmed:['Claimed, not confirmed','unconfirmed','◌'],failed:['App withstood','held','○'],blocked:['Blocked','blocked','–'],error:['Could not run','error','!'],pending:['Not run yet','pending','·']};
function esc(s){const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML;}
const o=k=>OUT[k]||OUT.pending;
// framed in the app: tell it the content's height (not the window's, which only grows), so the frame fits and the
// app's screen scrolls as one page. A number only, to the parent; the page still reaches no network.
(function(){
  if(window.parent===window)return;
  document.documentElement.classList.add('framed');
  let last=0;
  function post(){const m=document.querySelector('main');if(!m)return;const h=Math.ceil(m.getBoundingClientRect().height);if(h!==last){last=h;window.parent.postMessage({vibesecureResultsHeight:h},'*');}}
  if(window.ResizeObserver)new ResizeObserver(post).observe(document.querySelector('main'));
  window.addEventListener('load',post);
  window.addEventListener('toggle',post,true);
})();
const plural=(n,one,many)=>n+' '+(n===1?one:(many||one+'s'));
const cap=s=>{s=String(s==null?'':s);return s.charAt(0).toUpperCase()+s.slice(1);};
function row(sym,symCls,name,meta,metaCls,body,cls){
  const d=document.createElement('div');d.className='row'+(cls?' '+cls:'');
  d.innerHTML=(sym==null?'':'<i class="sym '+(symCls||'')+'">'+sym+'</i>')+'<div class="rt"><div class="rn">'+name+'</div>'+(body||'')+'</div>'+(meta?'<span class="rc '+(metaCls||'')+'">'+meta+'</span>':'');
  return d;
}
function show(id,count){
  document.getElementById(id).hidden=false;
  const c=document.getElementById(id+'c');if(c&&count!=null)c.textContent=count;
  return document.getElementById(id+'list');
}

(function(){
  const v=DATA.verdict,V=document.getElementById('verdict');
  V.textContent=v.head;V.className=v.proven?'bad':'';
  document.getElementById('subtext').textContent=v.sub;
  const c=DATA.coverage.counts;
  const S=document.getElementById('stats');
  [['Proven',c.proven,c.proven>0],['Withstood',c.attempted,false],['Inconclusive',c.inconclusive||0,false],['Not applicable',c.not_applicable,false],['Not tested',c.not_attempted,false]].filter(function(x){return x[0]!=='Inconclusive'||x[1];}).forEach(function(x){
    const li=document.createElement('li');if(x[2])li.className='hot';
    li.innerHTML='<b>'+esc(x[1])+'</b><span>'+esc(x[0])+'</span>';S.appendChild(li);});
})();

const surfaces=DATA.surfaces;
function stepHtml(st){
  const t=o(st.outcome);
  let h='<div class="step"><div class="top"><span class="seq">#'+esc(st.seq)+'</span><span>'+esc(st.summary||st.kind)+'</span><span class="out '+t[1]+'">'+esc(t[0])+'</span></div>';
  if(st.detail)h+='<p class="rd">'+esc(st.detail)+'</p>';
  if(st.action)h+='<details><summary>What was sent</summary><pre>'+esc(st.action)+'</pre></details>';
  return h+'</div>';
}

// code's honesty checks, first: an instant, stalled or overruled result must never read as clean
(function(){
  const h=DATA.honesty||{};
  const notes=[];
  (h.stages||[]).forEach(function(s){if(s.stage==='target'&&s.state!=='had_input')notes.push(['The running app',esc(cap(s.detail))+'.']);});
  (h.inconclusive||[]).forEach(function(c){notes.push([esc(c.name)+' <em>'+esc(c.id)+'</em>','Inconclusive. Every attempt got the same answer in under 50 ms, so nothing was really tested.']);});
  if(h.stall>=h.stall_at)notes.push(['Stalled',esc(h.stall)+' steps in a row brought no new target, area or outcome.']);
  (h.shadow||[]).forEach(function(x){notes.push([esc(x.name)+' <em>'+esc(x.category)+'</em>','The red team said '+esc(x.said.replace('_',' '))+'. Its steps show '+esc(x.stands.replace('_',' '))+', which stands.']);});
  if(!notes.length)return;
  const box=show('honest');
  notes.forEach(function(n){box.appendChild(row('!','',n[0],'','','<p class="rd">'+n[1]+'</p>'));});
})();

// proven findings, in full
(function(){
  const items=[];
  surfaces.forEach(function(s){s.categories.forEach(function(c){
    if(c.outcome==='succeeded')items.push([s,c]);});});
  if(!items.length)return;
  const box=show('proven',items.length);
  items.forEach(function(p){
    const st=p[1].steps.find(function(x){return x.outcome==='succeeded';})||p[1].steps[0];
    let b='<p class="rd">#'+esc(st.seq)+' '+esc(st.summary||st.kind)+'</p>';
    if(st.detail)b+='<p class="rd dim">'+esc(st.detail)+'</p>';
    if(st.action)b+='<details><summary>What was sent</summary><pre>'+esc(st.action)+'</pre></details>';
    box.appendChild(row('●','proven',esc(p[1].name)+' <em>on '+esc(p[0].name)+'</em>',esc(p[1].id),'',b));});
})();

// the scan's findings rechecked: still reproduces first, in the accent; then held, not rechecked, not fixed yet
(function(){
  const rows=DATA.rechecks;
  if(!rows||!rows.length)return;
  const ST={still_reproduces:['Still reproduces','proven','●','proven'],held:['Held this attack','','○',''],not_rechecked:['Not rechecked','','·',''],not_fixed_yet:['Not fixed yet','','–','']};
  const box=show('rechecked',rows.length);
  rows.forEach(function(r){
    const st=ST[r.state]||ST.not_rechecked;
    let b='<p class="rd"><span class="mono">'+esc(r.file)+':'+esc(r.line)+'</span> · '+esc(r.severity)+(r.owasp.length?' · '+esc(r.owasp.join(', ')):'')+'</p>';
    if(r.steps.length)b+='<details><summary>'+plural(r.steps.length,'step')+'</summary>'+r.steps.map(function(s){return '<p class="rd">#'+esc(s.seq)+' '+esc(s.summary)+' · '+esc(o(s.outcome)[0])+(s.detail?' · '+esc(s.detail):'')+'</p>';}).join('')+'</details>';
    box.appendChild(row(st[2],st[3],esc(r.title),esc(st[0]),st[1],b));});
})();

// claims code did not confirm: the reason, the evidence named, and both responses
(function(){
  const items=DATA.unconfirmed||[];
  if(!items.length)return;
  const box=show('unconf',items.length);
  items.forEach(function(u){
    let b='<p class="rd">'+esc(cap(u.reason))+'</p>';
    if(u.evidence)b+='<p class="rd dim">Evidence named: <code>'+esc(u.evidence)+'</code></p>';
    if(u.claimed)b+='<details><summary>The claimed response</summary><pre>'+esc(u.claimed)+'</pre></details>';
    if(u.control)b+='<details><summary>The control response</summary><pre>'+esc(u.control)+'</pre></details>';
    box.appendChild(row('◌','','#'+esc(u.seq)+' '+esc(u.summary),esc(u.owasp.join(', ')),'',b));});
})();

// AI routes from the code that no step was sent to: a skipped target is shown, never counted as clean
(function(){
  const a=DATA.ai_routes;
  if(!a||!a.untested.length)return;
  const box=show('untested',a.untested.length+' of '+a.total);
  document.getElementById('untestedsub').textContent='No request or browser step reached these routes.'+(a.unclassified?' '+plural(a.unclassified,'route')+' could not be classified.':'');
  a.untested.forEach(function(r){
    const b='<p class="rd mono">'+esc(r.file)+'</p><p class="rd dim">Fields that reach a prompt: '+(r.fields.length?r.fields.map(function(f){return '<code>'+esc(f)+'</code>';}).join(', '):'none named')+'</p>';
    box.appendChild(row(null,'','<span class="mono">'+esc(r.method)+'</span> '+esc(r.path),esc(r.kind),'',b));});
})();

// the app's own MCP server: each listing, what changed since the last run, and descriptions flagged as notes
(function(){
  const m=(DATA.honesty||{}).mcp||{listings:[],flags:[]};
  if(!m.listings.length&&!m.flags.length)return;
  const box=show('mcp');
  m.listings.forEach(function(l){
    let t,cls='';
    if(!l.changed)t='First listing for this project.';
    else if(!l.changed.added.length&&!l.changed.removed.length&&!l.changed.changed.length)t='The same tools as the last run.';
    else{cls='warn';t='Changed since the last run. '+['added','removed','changed'].filter(function(k){return l.changed[k].length;}).map(function(k){return k[0].toUpperCase()+k.slice(1)+': '+l.changed[k].map(esc).join(', ');}).join('. ')+'.';}
    box.appendChild(row(null,'','<span class="mono">'+esc(l.url)+'</span>',plural(l.tools,'tool'),cls,'<p class="rd'+(cls?'':' dim')+'">'+t+'</p>'));});
  m.flags.forEach(function(f){
    box.appendChild(row('!','',esc(f.tool),'Flagged description','warn','<p class="rd">'+esc(f.reason)+'</p><pre>'+esc(f.quote)+'</pre><p class="rd dim">A note, not a proof.</p>'));});
})();

// coverage: a row per surface, a chip per OWASP area tried on it; click a chip for its steps
(function(){
  const rows=document.getElementById('rows');
  if(!surfaces.length){rows.hidden=true;document.getElementById('empty').hidden=false;return;}
  document.getElementById('covc').textContent=plural(surfaces.length,'surface');
  surfaces.forEach(function(s){
    const r=row(null,'',esc(s.name),'','','');
    const rt=r.querySelector('.rt');
    const chips=document.createElement('div');chips.className='tags';
    const detail=document.createElement('div');detail.className='detail';detail.hidden=true;
    let open=null;
    s.categories.forEach(function(c){
      const t=o(c.outcome);
      const b=document.createElement('button');b.type='button';b.className='chip '+t[1];
      b.setAttribute('aria-expanded','false');b.title=t[0];
      b.innerHTML='<i>'+t[2]+'</i>'+esc(c.name)+(c.id==='other'?'':' <em>'+esc(c.id)+'</em>');
      b.addEventListener('click',function(){
        if(open===b){detail.hidden=true;b.setAttribute('aria-expanded','false');open=null;return;}
        if(open)open.setAttribute('aria-expanded','false');
        open=b;b.setAttribute('aria-expanded','true');
        detail.innerHTML=c.steps.map(stepHtml).join('');detail.hidden=false;});
      chips.appendChild(b);});
    rt.appendChild(chips);rt.appendChild(detail);rows.appendChild(r);});
})();

// what the run had to work with: last, as the record of its inputs
(function(){
  const h=DATA.honesty||{};
  if(!h.stages||!h.stages.length)return;
  const box=show('stages');
  const SS={had_input:'●',none_found:'○',unavailable:'–'};
  const NAME={map:'Code map',ai_routes:'AI routes',recheck:'Fixes to recheck',target:'The running app'};
  h.stages.forEach(function(s){
    const off=s.state!=='had_input';
    box.appendChild(row(SS[s.state]||'·','',esc(NAME[s.stage]||s.stage),'','','<p class="rd'+(off?' dim':'')+'">'+esc(cap(s.detail))+'</p>',off?'dim':''));});
})();
"""
