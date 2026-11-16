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

import re
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vibesecure.attack.coverage import counts, coverage_table
from vibesecure.l2 import owasp
from vibesecure.report.html import CSP, _fonts, _mark, embed_json
from vibesecure.schema.attack import AttackRun, AttackStep

ATTACK_HTML_FILE = "attack.html"
PAGE_MARK_NAME = "vibesecure-page"
PAGE_MARK = "attack-path-1"

# how an outcome looks: label and the orb's colour token
OUTCOMES = {
    "succeeded": ("Vulnerability proven", "proven"),
    "failed": ("App withstood", "held"),
    "blocked": ("Blocked / rejected", "blocked"),
    "error": ("Could not run", "error"),
    "pending": ("Not run yet", "pending"),
}
# which outcome a surface/category shows when its steps disagree: a proof always wins, then a real attempt that held
_OUTCOME_ORDER = ("succeeded", "failed", "error", "blocked", "pending")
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


def attack_graph_data(run: AttackRun) -> dict[str, Any]:
    """The run as the web's data: surfaces, the OWASP categories tried on each (with their steps), and the coverage."""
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
    }


def page(run: AttackRun) -> str:
    data = embed_json(attack_graph_data(run))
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
<header id="top">
  <div class="brand"><img src="{_mark()}" alt="" width="24" height="24"><span>Red team</span></div>
  <h1 id="verdict"></h1>
  <div class="sub" id="sub"><span id="subtext"></span> · {escape(run.target_url)} · {escape(aim)} · <span class="mode">{escape(run.mode.value)}</span> · <span id="status">{escape(run.status)}</span></div>
  <div id="legend"></div>
</header>
<main id="stage"><svg id="web" aria-hidden="true"></svg><p id="empty" hidden>No surfaces probed yet.</p></main>
<aside id="panel" hidden><button id="close" aria-label="Close">×</button><div id="pbody"></div></aside>
<script>/*__ATTACK_DATA__*/
const DATA = {data};
{_JS}
</script>
</body>
</html>
"""


def write_attack_graph(path: Path, run: AttackRun) -> Path:
    path.write_text(page(run), encoding="utf-8")
    return path


_CSS = """
:root[data-theme="redteam"]{
  --sans:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",system-ui,sans-serif;
  --mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;
  --bg:#0a0506; --bg2:#1a0708; --text:#f5e9ea; --text-2:#d9a7ab; --text-3:#a86b70; --line:rgba(255,80,90,.16);
  --proven:#ff453a; --held:#30d158; --blocked:#8e8e93; --error:#ff9f0a; --pending:#5a4a4c;
  --web:rgba(255,120,130,.22); --web-lit:rgba(255,160,170,.85);
  --glass:rgba(40,10,12,.55); --glass-edge:inset 0 1px 0 rgba(255,120,130,.22),0 18px 40px -18px rgba(0,0,0,.8),0 0 0 .5px rgba(255,80,90,.18);
}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{font-family:var(--sans);color:var(--text);font-size:14px;
  background:radial-gradient(1000px 700px at 12% -10%,#3a0d10 0%,transparent 60%),radial-gradient(900px 680px at 100% 0%,#2a0608 0%,transparent 55%),radial-gradient(1200px 900px at 50% 120%,#140305 0%,transparent 60%),var(--bg);
  background-attachment:fixed;display:flex;flex-direction:column}
#top{padding:14px 20px 12px;display:flex;flex-direction:column;gap:3px;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5;
  background:linear-gradient(180deg,rgba(10,5,6,.92),rgba(10,5,6,.68));backdrop-filter:blur(14px)}
.brand{display:flex;align-items:center;gap:8px;font-weight:700;font-size:14px;letter-spacing:.02em;color:var(--text-2)}
#verdict{font-size:21px;margin:2px 0 0;font-weight:650;letter-spacing:-.01em}
#verdict.bad{color:#ff8a8f}#verdict.ok{color:#7fe0b8}
.sub{font-size:12.5px;color:var(--text-2)}.mode{text-transform:uppercase;font-size:11px;letter-spacing:.06em;color:var(--text-3)}
#legend{display:flex;flex-wrap:wrap;gap:12px;margin-top:6px;font-size:12px;color:var(--text-2)}
#legend b{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:middle}
#legend .cov{margin-left:auto;color:var(--text-3)}
#stage{position:relative;flex:1;overflow:hidden;display:flex;align-items:center;justify-content:center;padding:6px}
#web{width:100%;height:100%;display:block;cursor:grab}
#empty{position:absolute;color:var(--text-3)}
#zoomctl{position:absolute;right:14px;bottom:14px;display:flex;flex-direction:column;gap:6px;z-index:4}
#zoomctl button{width:34px;height:34px;border:1px solid var(--line);border-radius:10px;background:rgba(20,6,8,.72);color:var(--text);font-size:17px;line-height:1;cursor:pointer;backdrop-filter:blur(8px)}
#zoomctl button:hover{background:rgba(255,80,90,.18)}

/* the web strands: drawn from nothing to full. Reduced motion shows them already drawn. */
.strand{fill:none;stroke:var(--web);stroke-width:1.1}
.ring{stroke:rgba(255,120,130,.12)}
.spoke{stroke-width:1.3}
.flow{fill:none;stroke:var(--web-lit);stroke-width:2.6;stroke-linecap:round;opacity:0;filter:url(#glow)}

.hub circle{fill:url(#hubfill);filter:url(#glow);transform-box:fill-box;transform-origin:center}
.hub .rim{fill:none;stroke:rgba(255,130,140,.55);stroke-width:1.5;filter:none}
.hub text{fill:#fff;font-weight:700;font-size:12px;text-anchor:middle;letter-spacing:.05em}

/* the liquid: a soft, merged colour haze behind the crisp orbs, so the web looks wet without hiding the data */
.liquid{opacity:0}
.liquid circle{fill:var(--c)}

.orb{cursor:pointer;transform-box:fill-box;transform-origin:center}
.orb .body{filter:drop-shadow(0 3px 7px rgba(0,0,0,.55))}
.orb .ring2{fill:none;stroke:#fff;stroke-opacity:0;stroke-width:2.5}
.orb.sel .ring2{stroke-opacity:.95}
.c-proven .body{fill:url(#g-proven)}.c-held .body{fill:url(#g-held)}.c-blocked .body{fill:url(#g-blocked)}.c-error .body{fill:url(#g-error)}.c-pending .body{fill:url(#g-pending)}
.olabel{fill:#fff;font-weight:800;text-anchor:middle;dominant-baseline:central;font-size:13px;font-family:var(--sans);letter-spacing:.02em;text-shadow:0 1px 3px rgba(0,0,0,.85);pointer-events:none}
.slabel{fill:var(--text-2);font-size:12px;font-weight:600}
.c-proven{--c:var(--proven)}.c-held{--c:var(--held)}.c-blocked{--c:var(--blocked)}.c-error{--c:var(--error)}.c-pending{--c:var(--pending)}

@media (prefers-reduced-motion: no-preference){
  .strand{stroke-dasharray:1;stroke-dashoffset:1;animation:draw .8s ease forwards var(--d,0s)}
  .liquid{animation:haze 1.1s ease forwards .6s}
  .orb{animation:pop .55s cubic-bezier(.2,1.5,.4,1) backwards var(--d,0s)}
  .hub circle{animation:pop .5s ease backwards}
  .flow{animation:flow 2.6s linear infinite var(--d,0s)}
  .olabel,.slabel{animation:fade .5s ease backwards var(--d,0s)}
}
@keyframes draw{to{stroke-dashoffset:0}}
@keyframes haze{to{opacity:.5}}
@keyframes pop{from{transform:scale(0);opacity:0}}
@keyframes fade{from{opacity:0}}
@keyframes flow{0%{stroke-dashoffset:var(--len);opacity:0}10%{opacity:.95}55%{opacity:.95}72%{stroke-dashoffset:0;opacity:0}100%{stroke-dashoffset:0;opacity:0}}

#panel{position:fixed;top:0;right:0;height:100%;width:min(420px,92vw);padding:20px;overflow:auto;z-index:10;
  background:var(--glass);backdrop-filter:blur(26px) saturate(1.5);box-shadow:var(--glass-edge);border-left:1px solid var(--line)}
#close{position:absolute;top:12px;right:14px;background:none;border:none;color:var(--text-2);font-size:24px;line-height:1;cursor:pointer}
#panel h2{font-size:17px;margin:4px 40px 10px 0;letter-spacing:-.01em}
#panel .tag{display:inline-block;margin:0 6px 6px 0;padding:3px 9px;border-radius:999px;font-size:11.5px;background:rgba(255,80,90,.12);color:var(--text-2);border:1px solid var(--line)}
#panel .tag.out{color:#fff;background:color-mix(in srgb,var(--c) 32%,transparent);border-color:color-mix(in srgb,var(--c) 50%,transparent)}
#panel h3{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--text-3);margin:16px 0 6px}
#panel .step{border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin:0 0 9px}
#panel .step .s-top{display:flex;gap:8px;align-items:baseline;margin-bottom:4px}
#panel .step .seq{color:var(--text-3);font-family:var(--mono);font-size:11px}
#panel .step .sum{font-size:13px}
#panel pre{white-space:pre-wrap;word-break:break-word;background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:10px;padding:9px 11px;font-family:var(--mono);font-size:11.5px;color:var(--text);margin:6px 0 0}
#panel .det{margin:6px 0 0;line-height:1.5;color:var(--text-2);font-size:12.5px}
#panel .dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--c);flex:none}
"""

_JS = r"""
const SVG=document.getElementById('web'),STAGE=document.getElementById('stage');
const PANEL=document.getElementById('panel'),PBODY=document.getElementById('pbody');
const OUT={succeeded:['Vulnerability proven','proven'],failed:['App withstood','held'],blocked:['Blocked / rejected','blocked'],error:['Could not run','error'],pending:['Not run yet','pending']};
const NS='http://www.w3.org/2000/svg';
function esc(s){const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML;}
function mk(tag,attrs){const e=document.createElementNS(NS,tag);for(const k in (attrs||{}))e.setAttribute(k,attrs[k]);return e;}

// header: verdict, legend, coverage counts
(function(){
  const v=DATA.verdict, V=document.getElementById('verdict');
  V.textContent=v.head; V.className=v.proven?'bad':(v.probed?'ok':'');
  document.getElementById('subtext').textContent=v.sub;
  const L=document.getElementById('legend');
  for(const [o,tok] of [['succeeded','proven'],['failed','held'],['blocked','blocked'],['error','error']]){
    const s=document.createElement('span');s.innerHTML='<b style="background:var(--'+tok+')"></b>'+esc(OUT[o][0]);L.appendChild(s);}
  const c=DATA.coverage.counts,cov=document.createElement('span');cov.className='cov';
  cov.textContent='OWASP: '+c.proven+' proven · '+c.attempted+' attempted · '+c.not_applicable+' n/a · '+c.not_attempted+' not attempted';
  L.appendChild(cov);
})();

const surfaces=DATA.surfaces;
if(!surfaces.length){document.getElementById('empty').hidden=false;}

// defs: the gooey "liquid" filter (blur then threshold the alpha so the haze blobs fuse), a glow, and a glossy
// radial gradient per outcome so the crisp orbs read as wet beads rather than flat discs
function defs(){
  const grad=(id,a,b,c)=>'<radialGradient id="'+id+'" cx="50%" cy="32%" r="72%"><stop offset="0%" stop-color="'+a+'"/><stop offset="68%" stop-color="'+b+'"/><stop offset="100%" stop-color="'+c+'"/></radialGradient>';
  const d=mk('defs');
  d.innerHTML=
    '<filter id="goo" color-interpolation-filters="sRGB" x="-40%" y="-40%" width="180%" height="180%">'+
      '<feGaussianBlur in="SourceGraphic" stdDeviation="10" result="b"/>'+
      '<feColorMatrix in="b" mode="matrix" values="1 0 0 0 0  0 1 0 0 0  0 0 1 0 0  0 0 0 20 -9"/>'+
    '</filter>'+
    '<filter id="glow" x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="3.2"/></filter>'+
    grad('hubfill','#ff8a8f','#c01f28','#5a0d12')+
    grad('g-proven','#ff9a93','#ff453a','#8c1710')+grad('g-held','#8ef0b2','#1f9e4e','#0b5a2b')+
    grad('g-blocked','#cfd2d6','#8e8e93','#4a4a4e')+grad('g-error','#ffd083','#ff9f0a','#8a5300')+grad('g-pending','#8a7577','#5a4a4c','#2e2425');
  return d;
}

function build(){
  SVG.replaceChildren();
  SVG.appendChild(defs());
  if(!surfaces.length)return;
  const N=surfaces.length;
  const Rin=120, Rout=300, pad=92;
  const size=(Rout+pad)*2;
  SVG.setAttribute('viewBox',[-size/2,-size/2,size,size].join(' '));
  SVG.setAttribute('preserveAspectRatio','xMidYMid meet');
  const ang=i=>-Math.PI/2 + i*2*Math.PI/N;
  const pt=(i,r)=>[Math.cos(ang(i))*r, Math.sin(ang(i))*r];
  // spread each spoke's orbs across the whole band, so a lone orb sits mid-web and the outer web is not left empty
  const radiusFor=(k,count)=> count<=1 ? (Rin+Rout)/2 : Rin+(Rout-Rin)*k/(count-1);

  // VIEW holds everything the person zooms and pans; defs stay on the root so the filters resolve
  const VIEW=mk('g',{id:'view'});
  const gRings=mk('g'), gSpokes=mk('g'), gFlow=mk('g'), gLiquid=mk('g',{class:'liquid',filter:'url(#goo)'}), gOrbs=mk('g'), gLabel=mk('g');

  // three guide rings weave the web (need at least 3 spokes to close a polygon)
  if(N>=3){
    [Rin,(Rin+Rout)/2,Rout].forEach((r,k)=>{
      let dpath='';
      for(let i=0;i<N;i++){const[x,y]=pt(i,r);dpath+=(i?'L':'M')+x.toFixed(1)+','+y.toFixed(1);}
      dpath+='Z';
      const p=mk('path',{class:'strand ring',d:dpath});p.style.setProperty('--d',(0.5+k*0.14)+'s');
      gRings.appendChild(p);
    });
  }
  // the hub
  const hub=mk('g',{class:'hub'});
  hub.appendChild(mk('circle',{r:40,cx:0,cy:0}));
  hub.appendChild(mk('circle',{class:'rim',r:47,cx:0,cy:0}));
  const ht=mk('text',{x:0,y:0,dy:'.35em'});ht.textContent='target';hub.appendChild(ht);

  // each surface: a spoke out from the hub, its categories strung along it, a surface label at the rim
  surfaces.forEach((s,i)=>{
    const [ox,oy]=pt(i,Rout);
    const spoke=mk('path',{class:'strand spoke',d:'M0,0L'+ox.toFixed(1)+','+oy.toFixed(1)});
    spoke.style.setProperty('--d',(i*0.05)+'s');
    gSpokes.appendChild(spoke);
    // the liquid pulse that runs out along the spoke as the web lights up
    const len=Math.hypot(ox,oy);
    const flow=mk('path',{class:'flow',d:'M0,0L'+ox.toFixed(1)+','+oy.toFixed(1),pathLength:len});
    flow.style.strokeDasharray=(len*0.15)+' '+len;
    flow.style.setProperty('--len',len);
    flow.style.setProperty('--d',(0.7+i*0.1)+'s');
    gFlow.appendChild(flow);

    const count=s.categories.length;
    s.categories.forEach((cat,j)=>{
      const r=radiusFor(j,count);
      const [cx,cy]=pt(i,r);
      const tok=(OUT[cat.outcome]||OUT.pending)[1];
      const rad=Math.min(34, 23+Math.min(cat.steps.length,7)*1.7);  // busier categories read a little larger
      // the liquid haze behind: a soft, slightly larger blob that the goo filter melts into its neighbours
      gLiquid.appendChild(mk('circle',{class:'c-'+tok,cx:cx.toFixed(1),cy:cy.toFixed(1),r:(rad+7).toFixed(1)}));
      // the crisp orb on top. Outer group holds the position; the inner .orb scales, so the translate is never overwritten
      const wrap=mk('g',{transform:'translate('+cx.toFixed(1)+','+cy.toFixed(1)+')'});
      const g=mk('g',{class:'orb c-'+tok});
      g.style.setProperty('--d',(0.6+i*0.05+j*0.12)+'s');
      g.appendChild(mk('circle',{class:'body',r:rad,cx:0,cy:0}));
      g.appendChild(mk('circle',{class:'ring2',r:(rad+5).toFixed(1),cx:0,cy:0}));
      g.dataset.i=i;g.dataset.j=j;
      g.addEventListener('click',()=>{if(!panned)openCat(i,j);});
      wrap.appendChild(g);gOrbs.appendChild(wrap);
      // the OWASP id, as a separate layer on top so nothing blurs the text
      const t=mk('text',{class:'olabel',x:cx.toFixed(1),y:cy.toFixed(1)});
      t.textContent=cat.id==='other'?'·':cat.id;
      t.style.setProperty('--d',(0.8+i*0.05+j*0.12)+'s');
      gLabel.appendChild(t);
    });
    // surface name at the outer rim, nudged outward and aligned to the side it sits on
    const [lx,ly]=pt(i,Rout+22);
    const t=mk('text',{class:'slabel',x:lx.toFixed(1),y:ly.toFixed(1),dy:'.35em'});
    t.setAttribute('text-anchor',Math.abs(lx)<10?'middle':(lx>0?'start':'end'));
    t.textContent=s.name;t.style.setProperty('--d',(0.9+i*0.05)+'s');
    gLabel.appendChild(t);
  });

  VIEW.appendChild(gRings);VIEW.appendChild(gSpokes);VIEW.appendChild(gFlow);VIEW.appendChild(gLiquid);VIEW.appendChild(hub);VIEW.appendChild(gOrbs);VIEW.appendChild(gLabel);
  SVG.appendChild(VIEW);
  return VIEW;
}

// --- zoom and pan: a transform on the VIEW group, on top of the viewBox that fits the web to start ---
let VIEW=null, scale=1, tx=0, ty=0, panned=false;
function applyView(){ if(VIEW) VIEW.setAttribute('transform','translate('+tx.toFixed(2)+' '+ty.toFixed(2)+') scale('+scale.toFixed(3)+')'); }
function fitScale(){ const r=SVG.getBoundingClientRect(), vb=SVG.viewBox.baseVal; return {s:Math.min(r.width/vb.width, r.height/vb.height), r:r, vb:vb}; }
function cursorVB(e){ const {s,r,vb}=fitScale(); const ox=(r.width-vb.width*s)/2, oy=(r.height-vb.height*s)/2;
  return [ (e.clientX-r.left-ox)/s + vb.x, (e.clientY-r.top-oy)/s + vb.y ]; }
function zoomAt(cx,cy,factor){ const s2=Math.max(0.45, Math.min(6, scale*factor)); tx=cx-(cx-tx)*(s2/scale); ty=cy-(cy-ty)*(s2/scale); scale=s2; applyView(); }
function resetView(){ scale=1; tx=0; ty=0; applyView(); }
SVG.style.touchAction='none';
SVG.addEventListener('wheel',e=>{ e.preventDefault(); const [cx,cy]=cursorVB(e); zoomAt(cx,cy, e.deltaY<0?1.15:1/1.15); }, {passive:false});
let down=false, px=0, py=0;
SVG.addEventListener('pointerdown',e=>{ down=true; panned=false; px=e.clientX; py=e.clientY; SVG.setPointerCapture(e.pointerId); SVG.style.cursor='grabbing'; });
SVG.addEventListener('pointermove',e=>{ if(!down)return; const dx=e.clientX-px, dy=e.clientY-py; if(Math.abs(dx)+Math.abs(dy)>4)panned=true; const {s}=fitScale(); tx+=dx/s; ty+=dy/s; px=e.clientX; py=e.clientY; applyView(); });
function endPan(){ down=false; SVG.style.cursor='grab'; }
SVG.addEventListener('pointerup',endPan); SVG.addEventListener('pointercancel',endPan);
SVG.style.cursor='grab';
// zoom controls, overlaid on the stage
(function(){
  const bar=document.createElement('div'); bar.id='zoomctl';
  const mkbtn=(txt,title,fn)=>{const b=document.createElement('button');b.type='button';b.textContent=txt;b.title=title;b.addEventListener('click',fn);bar.appendChild(b);return b;};
  mkbtn('+','Zoom in',()=>zoomAt(0,0,1.25));
  mkbtn('−','Zoom out',()=>zoomAt(0,0,1/1.25));
  mkbtn('⤢','Fit',resetView);
  STAGE.appendChild(bar);
})();

function openCat(i,j){
  const s=surfaces[i], cat=s.categories[j];
  document.querySelectorAll('.orb.sel').forEach(e=>e.classList.remove('sel'));
  const node=SVG.querySelector('.orb[data-i="'+i+'"][data-j="'+j+'"]');if(node)node.classList.add('sel');
  const [lab,tok]=OUT[cat.outcome]||OUT.pending;
  let h='<h2>'+esc(s.name)+' · '+esc(cat.name)+'</h2>';
  h+='<div><span class="tag out c-'+tok+'" style="--c:var(--'+tok+')"><span class="dot"></span> '+esc(lab)+'</span>';
  if(cat.id!=='other')h+='<span class="tag">'+esc(cat.id)+'</span>';
  h+='<span class="tag">'+esc(cat.steps.length)+' step'+(cat.steps.length===1?'':'s')+'</span></div>';
  cat.steps.forEach(st=>{
    const [sl,stok]=OUT[st.outcome]||OUT.pending;
    h+='<div class="step c-'+stok+'">';
    h+='<div class="s-top"><span class="dot"></span><span class="seq">#'+esc(st.seq)+'</span><span class="sum">'+esc(st.summary||st.kind)+'</span></div>';
    h+='<div class="tag out c-'+stok+'" style="--c:var(--'+stok+')">'+esc(sl)+'</div>';
    h+='<span class="tag">'+esc(st.kind)+'</span><span class="tag">'+esc(st.approval)+'</span>';
    h+='<pre>'+esc(st.action)+'</pre>';
    if(st.detail)h+='<div class="det">'+esc(st.detail)+'</div>';
    h+='</div>';
  });
  PBODY.innerHTML=h;PANEL.hidden=false;
}
document.getElementById('close').addEventListener('click',()=>{PANEL.hidden=true;document.querySelectorAll('.orb.sel').forEach(e=>e.classList.remove('sel'));});
document.addEventListener('keydown',e=>{
  if(e.key==='Escape')document.getElementById('close').click();
  else if(e.key==='+'||e.key==='=')zoomAt(0,0,1.25);
  else if(e.key==='-'||e.key==='_')zoomAt(0,0,1/1.25);
  else if(e.key==='0')resetView();
});
VIEW=build();
applyView();
"""
