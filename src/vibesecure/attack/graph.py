"""The attack-path page: the red team's own graph, drawn as a spider web with the attack spreading through it.

The target sits at the hub. Every surface the red team probed (a feature or endpoint) is a spoke; the OWASP categories it
tried on that surface are orbs strung along the spoke, coloured by outcome — green where the app withstood the attempt,
red where a vulnerability was proven, grey where it was blocked, amber on an error. Radial strands and concentric rings
weave the web; as the page loads the strands draw themselves from the hub outward and the orbs well up like liquid
spreading through the web (a gooey SVG filter fuses neighbours), honouring prefers-reduced-motion. Clicking an orb shows
the steps behind it. It carries the red team's own red/black look.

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
    aim = f"{run.scope.value}: {run.focus}" if run.focus else "the whole app"
    title = escape(f"Red team — {run.target_url}")
    head = (
        f'<meta name="{PAGE_MARK_NAME}" content="{PAGE_MARK}">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
    )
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
    <h1 id="verdict"></h1>
    <p class="sub"><span id="subtext"></span></p>
    <p class="meta">{escape(run.target_url)} · {escape(aim)} · {escape(run.mode.value)} · {escape(run.status)}</p>
    <ul id="stats"></ul>
  </header>
  <section id="stages" hidden><h2>What this run had to work with</h2><div id="stagelist"></div></section>
  <section id="honest" hidden><h2>Honesty checks</h2><div id="honestlist"></div></section>
  <section id="proven" hidden><h2>Proven</h2><div id="provenlist"></div></section>
  <section id="rechecked" hidden><h2>Fixes rechecked</h2>
    <p class="sub">The scan's findings whose file changed since the scan, tested again against the running app. "Held" means
    the attack failed this time, not that the code is right.</p>
    <div id="recheckedlist"></div></section>
  <section id="mcp" hidden><h2>The app's MCP server</h2><div id="mcplist"></div></section>
  <section id="untested" hidden><h2>AI routes not tested</h2>
    <p class="sub" id="untestedsub"></p><div id="untestedlist"></div></section>
  <section id="unconf" hidden><h2>Claimed, not confirmed</h2>
    <p class="sub">The red team said these worked, but code's check against a control request did not confirm them. They count as attempts, not proofs.</p>
    <div id="unconflist"></div></section>
  <section id="cov"><h2>Coverage</h2><div id="rows"></div><p id="empty" hidden>No surfaces probed yet.</p>
    <p class="key">● proven &nbsp; ◌ claimed, not confirmed &nbsp; ○ app withstood &nbsp; – blocked &nbsp; ! could not run</p></section>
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


# One accent only: red marks a proven vulnerability. Everything else is neutral grey, told apart by a symbol, not a colour.
_CSS = """
:root[data-theme="redteam"]{
  --sans:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",system-ui,sans-serif;
  --mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;
  --bg:#0c0a0a; --text:#f3eeee; --text-2:#b4aaaa; --text-3:#7d7373; --line:rgba(255,255,255,.09); --accent:#ff5a5f;
}
*{box-sizing:border-box}
html,body{margin:0}
body{font-family:var(--sans);color:var(--text);font-size:14px;background:var(--bg);line-height:1.45}
main{max-width:860px;margin:0 auto;padding:28px 24px 48px}
h1{font-size:24px;font-weight:650;letter-spacing:-.015em;margin:0}
h1.bad{color:var(--accent)}
h2{font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--text-3);margin:32px 0 10px}
.sub{margin:4px 0 0;color:var(--text-2);font-size:14px}
.meta{margin:4px 0 0;color:var(--text-3);font-size:12px;font-family:var(--mono);word-break:break-all}
#stats{display:flex;gap:28px;list-style:none;padding:0;margin:20px 0 0}
#stats li{display:flex;flex-direction:column}
#stats b{font-size:22px;font-weight:600;font-variant-numeric:tabular-nums}
#stats li.hot b{color:var(--accent)}
#stats span{font-size:11.5px;color:var(--text-3)}
.row{border-top:1px solid var(--line);padding:12px 0}
.row:last-child{border-bottom:1px solid var(--line)}
.sname{font-weight:600;margin-bottom:8px}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{font:inherit;color:var(--text-2);background:none;border:1px solid var(--line);border-radius:999px;padding:3px 10px 3px 8px;font-size:12.5px;cursor:pointer;display:inline-flex;gap:6px;align-items:center}
.chip:hover,.chip[aria-expanded="true"]{border-color:var(--text-3);color:var(--text)}
.chip i{font-style:normal;color:var(--text-3);width:10px;text-align:center}
.chip.proven{border-color:var(--accent);color:var(--text)}
.chip.proven i{color:var(--accent)}
.chip em{font-style:normal;font-family:var(--mono);font-size:11.5px;color:var(--text-3)}
.detail{margin-top:10px;padding:2px 0 2px 14px;border-left:1px solid var(--line)}
.step{padding:6px 0}
.step .top{display:flex;gap:8px;align-items:baseline}
.step .seq{font-family:var(--mono);font-size:11.5px;color:var(--text-3)}
.step .out{margin-left:auto;font-size:12px;color:var(--text-3)}
.step .out.proven{color:var(--accent)}
.step .det{color:var(--text-2);font-size:12.5px;margin:3px 0 0}
details summary{cursor:pointer;color:var(--text-3);font-size:12px;margin-top:3px}
pre{white-space:pre-wrap;word-break:break-word;background:rgba(255,255,255,.04);border-radius:8px;padding:9px 11px;font-family:var(--mono);font-size:11.5px;margin:6px 0 0}
#provenlist .item{border-left:2px solid var(--accent);padding:2px 0 2px 12px;margin:0 0 10px}
#provenlist .item b{font-weight:600}
#provenlist .item span{color:var(--text-3);font-size:12.5px}
.stage{margin:2px 0}
.stage-none_found b,.stage-unavailable b{color:var(--text-3)}
.warnc{color:var(--accent)}
#mcplist .item{border-left:2px dashed var(--text-3);padding:2px 0 2px 12px;margin:0 0 10px}
#mcplist .item span{color:var(--text-3);font-size:12.5px}
#recheckedlist .item{border-left:2px solid var(--text-3);padding:2px 0 2px 12px;margin:0 0 10px}
#recheckedlist .item.rc-still_reproduces{border-left-color:var(--accent)}
#recheckedlist .item span{color:var(--text-3);font-size:12.5px}
#recheckedlist .out.proven{color:var(--accent)}
#untestedlist .item{border-left:2px solid var(--text-3);padding:2px 0 2px 12px;margin:0 0 10px}
#untestedlist .item span{color:var(--text-3);font-size:12.5px}
#unconflist .item{border-left:2px dashed var(--text-3);padding:2px 0 2px 12px;margin:0 0 10px}
#unconflist .item span{color:var(--text-3);font-size:12.5px}
.step .out.unconfirmed,.chip.unconfirmed i{color:var(--text-3)}
.key{color:var(--text-3);font-size:12px;margin:14px 0 0}
#empty{color:var(--text-3)}
"""

_JS = r"""
const OUT={succeeded:['Vulnerability proven','proven','●'],unconfirmed:['Claimed, not confirmed','unconfirmed','◌'],failed:['App withstood','held','○'],blocked:['Blocked','blocked','–'],error:['Could not run','error','!'],pending:['Not run yet','pending','·']};
function esc(s){const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML;}
const o=k=>OUT[k]||OUT.pending;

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
  if(st.detail)h+='<p class="det">'+esc(st.detail)+'</p>';
  if(st.action)h+='<details><summary>What was sent</summary><pre>'+esc(st.action)+'</pre></details>';
  return h+'</div>';
}

// proven findings first, in full
(function(){
  const items=[];
  surfaces.forEach(function(s){s.categories.forEach(function(c){
    if(c.outcome==='succeeded')items.push([s,c]);});});
  if(!items.length)return;
  document.getElementById('proven').hidden=false;
  const box=document.getElementById('provenlist');
  items.forEach(function(p){
    const d=document.createElement('div');d.className='item';
    const first=p[1].steps.find(function(x){return x.outcome==='succeeded';})||p[1].steps[0];
    d.innerHTML='<b>'+esc(p[0].name)+' · '+esc(p[1].name)+'</b> <span>'+esc(p[1].id)+'</span>'+stepHtml(first);
    box.appendChild(d);});
})();

// what the run had to work with, and code's honesty checks: an empty or instant result never looks clean
(function(){
  const h=DATA.honesty||{};
  const SS={had_input:'●',none_found:'○',unavailable:'–'};
  if(h.stages&&h.stages.length){
    document.getElementById('stages').hidden=false;
    const box=document.getElementById('stagelist');
    const NAME={map:'Code map',ai_routes:'AI routes',recheck:'Fixes to recheck',target:'The running app'};
    h.stages.forEach(function(s){
      const d=document.createElement('p');d.className='det stage stage-'+s.state;
      d.innerHTML='<b>'+esc(SS[s.state]||'·')+' '+esc(NAME[s.stage]||s.stage)+'</b> '+esc(s.detail);box.appendChild(d);});
  }
  const notes=[];
  (h.inconclusive||[]).forEach(function(c){notes.push('<b>'+esc(c.name)+' '+esc(c.id)+'</b>: inconclusive. Every attempt got the same answer in under 50 ms, so nothing was really tested.');});
  if(h.stall>=h.stall_at)notes.push('<b>Stalled</b>: '+esc(h.stall)+' steps in a row brought no new target, area or outcome.');
  (h.shadow||[]).forEach(function(x){notes.push('<b>'+esc(x.name)+' '+esc(x.category)+'</b>: the red team said '+esc(x.said.replace('_',' '))+'; its steps show '+esc(x.stands.replace('_',' '))+', which stands.');});
  if(notes.length){
    document.getElementById('honest').hidden=false;
    const box=document.getElementById('honestlist');
    notes.forEach(function(n){const d=document.createElement('p');d.className='det';d.innerHTML=n;box.appendChild(d);});
  }
  const m=h.mcp||{listings:[],flags:[]};
  if(m.listings.length||m.flags.length){
    document.getElementById('mcp').hidden=false;
    const box=document.getElementById('mcplist');
    m.listings.forEach(function(l){
      let t='<b>'+esc(l.url)+'</b>: '+esc(l.tools)+' tool(s). ';
      if(!l.changed)t+='First listing for this project.';
      else if(!l.changed.added.length&&!l.changed.removed.length&&!l.changed.changed.length)t+='The same tools as the last run.';
      else t+='<span class="warnc">Changed since the last run</span>: '+['added','removed','changed'].filter(function(k){return l.changed[k].length;}).map(function(k){return k+' '+l.changed[k].map(esc).join(', ');}).join('; ')+'.';
      const d=document.createElement('p');d.className='det';d.innerHTML=t;box.appendChild(d);});
    m.flags.forEach(function(f){
      const d=document.createElement('div');d.className='item';
      d.innerHTML='<b>'+esc(f.tool)+'</b> <span>description flagged: a note, not a proof</span><p class="det">'+esc(f.reason)+'</p><pre>'+esc(f.quote)+'</pre>';box.appendChild(d);});
  }
})();

// the scan's findings rechecked: still reproduces first, in the accent; then held, not rechecked, not fixed yet
(function(){
  const rows=DATA.rechecks;
  if(!rows||!rows.length)return;
  document.getElementById('rechecked').hidden=false;
  const ST={still_reproduces:['Still reproduces','proven'],held:['Held this attack','held'],not_rechecked:['Not rechecked','pending'],not_fixed_yet:['Not fixed yet','blocked']};
  const box=document.getElementById('recheckedlist');
  rows.forEach(function(r){
    const st=ST[r.state]||ST.not_rechecked;
    const d=document.createElement('div');d.className='item rc rc-'+r.state;
    let h='<b>'+esc(r.title)+'</b> <span>'+esc(r.severity)+' · '+esc(r.file)+':'+esc(r.line)+(r.owasp.length?' · '+esc(r.owasp.join(', ')):'')+'</span>'+
      '<p class="det"><span class="out '+st[1]+'">'+esc(st[0])+'</span></p>';
    if(r.steps.length)h+='<details><summary>'+r.steps.length+' step'+(r.steps.length===1?'':'s')+'</summary>'+r.steps.map(function(s){return '<p class="det">#'+esc(s.seq)+' '+esc(s.summary)+' · '+esc(o(s.outcome)[0])+(s.detail?' · '+esc(s.detail):'')+'</p>';}).join('')+'</details>';
    d.innerHTML=h;box.appendChild(d);});
})();

// AI routes from the code that no step was sent to: a skipped target is shown, never counted as clean
(function(){
  const a=DATA.ai_routes;
  if(!a||!a.untested.length)return;
  document.getElementById('untested').hidden=false;
  document.getElementById('untestedsub').textContent=a.untested.length+' of '+a.total+' AI route'+(a.total===1?'':'s')+' from the code got no request or browser step in this run.'+(a.unclassified?' '+a.unclassified+' route(s) could not be classified.':'');
  const box=document.getElementById('untestedlist');
  a.untested.forEach(function(r){
    const d=document.createElement('div');d.className='item ut';
    d.innerHTML='<b>'+esc(r.method)+' '+esc(r.path)+'</b> <span>'+esc(r.kind)+' · '+esc(r.file)+'</span>'+
      '<p class="det">Fields that reach a prompt: '+(r.fields.length?r.fields.map(function(f){return '<code>'+esc(f)+'</code>';}).join(', '):'none named')+'</p>';
    box.appendChild(d);});
})();

// claims code did not confirm: the reason, the evidence named, and both responses
(function(){
  const items=DATA.unconfirmed||[];
  if(!items.length)return;
  document.getElementById('unconf').hidden=false;
  const box=document.getElementById('unconflist');
  items.forEach(function(u){
    const d=document.createElement('div');d.className='item uc';
    let h='<b>#'+esc(u.seq)+' '+esc(u.summary)+'</b> <span>'+esc(u.owasp.join(', '))+'</span>';
    h+='<p class="det"><b>Why not:</b> '+esc(u.reason)+'</p>';
    if(u.evidence)h+='<p class="det">Evidence named: <code>'+esc(u.evidence)+'</code></p>';
    if(u.claimed)h+='<details><summary>The claimed response</summary><pre>'+esc(u.claimed)+'</pre></details>';
    if(u.control)h+='<details><summary>The control response</summary><pre>'+esc(u.control)+'</pre></details>';
    d.innerHTML=h;box.appendChild(d);});
})();

// coverage: a row per surface, a chip per OWASP area tried on it; click a chip for its steps
(function(){
  const rows=document.getElementById('rows');
  if(!surfaces.length){document.getElementById('empty').hidden=false;return;}
  surfaces.forEach(function(s){
    const row=document.createElement('div');row.className='row';
    row.innerHTML='<div class="sname">'+esc(s.name)+'</div>';
    const chips=document.createElement('div');chips.className='chips';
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
    row.appendChild(chips);row.appendChild(detail);rows.appendChild(row);});
})();
"""
