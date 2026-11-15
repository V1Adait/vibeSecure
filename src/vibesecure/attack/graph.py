"""The attack-path page: the red team's own graph, in the scan's visual language but drawn honestly for an attack.

One orb per step, in order, coloured by outcome — green where the app withstood the attempt, red where a vulnerability was
proven, grey where it was blocked, amber on an error. Arrows show the order the red team moved in; clicking a step shows
its action, outcome and evidence from the ledger. It carries the red team's own red/black look.

Self-contained, like the map page: the run data is embedded as escaped JSON (it can never close the script tag or be read
as a slot), the page shows it as text, and a Content-Security-Policy blocks every network request. No code from the scanned
app is executed; the ledger is our own records.
"""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from vibesecure.attack.coverage import counts, coverage_table
from vibesecure.l2 import owasp
from vibesecure.report.html import CSP, _fonts, _mark, embed_json
from vibesecure.schema.attack import AttackRun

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


def attack_graph_data(run: AttackRun) -> dict[str, Any]:
    """The run as the page's data: the path (steps in order) and the OWASP coverage, trimmed for size."""
    table = coverage_table(run)
    steps = [
        {
            "seq": s.seq, "id": s.id, "summary": s.summary[:200], "kind": s.kind.value,
            "attack_class": s.attack_class.value if s.attack_class else None,
            "owasp": [c for c in s.owasp if c in owasp.ALL],
            "approval": s.approval.value, "outcome": s.outcome.value,
            "action": s.action[:2000], "detail": s.detail[:600],
        }
        for s in run.steps
    ]
    cov = [{"id": cid, "name": owasp.ALL[cid], "status": table[cid].value} for cid in owasp.ALL]
    return {
        "run": {"id": run.id, "target": run.target_url, "scope": run.scope.value, "focus": run.focus, "mode": run.mode.value, "status": run.status},
        "steps": steps,
        "coverage": {"counts": counts(table), "categories": cov},
    }


def page(run: AttackRun) -> str:
    data = embed_json(attack_graph_data(run))
    aim = f"{run.scope.value}: {run.focus}" if run.focus else "whole app"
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
  <div class="brand"><img src="{_mark()}" alt="" width="26" height="26"><span>Red team</span></div>
  <div class="sub" id="sub">{escape(run.target_url)} · {escape(aim)} · <span class="mode">{escape(run.mode.value)}</span> · <span id="status">{escape(run.status)}</span></div>
  <div id="legend"></div>
</header>
<main id="stage"><svg id="links" aria-hidden="true"></svg><div id="nodes"></div><p id="empty" hidden>No steps yet.</p></main>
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
  --bg:#0a0506; --bg2:#1a0708; --text:#f5e9ea; --text-2:#d9a7ab; --text-3:#a86b70; --line:rgba(255,80,90,.18);
  --proven:#ff453a; --held:#30d158; --blocked:#8e8e93; --error:#ff9f0a; --pending:#5a4a4c;
  --glass:rgba(40,10,12,.55); --glass-edge:inset 0 1px 0 rgba(255,120,130,.22),0 18px 40px -18px rgba(0,0,0,.8),0 0 0 .5px rgba(255,80,90,.18);
  --orb-edge:inset 0 1px 0 rgba(255,255,255,.12),0 10px 24px -12px rgba(0,0,0,.9),0 0 0 .5px rgba(0,0,0,.5);
}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{font-family:var(--sans);color:var(--text);font-size:14px;
  background:radial-gradient(1000px 700px at 12% -10%,#3a0d10 0%,transparent 60%),radial-gradient(900px 680px at 100% 0%,#2a0608 0%,transparent 55%),radial-gradient(1200px 900px at 50% 120%,#1a0406 0%,transparent 60%),var(--bg);
  background-attachment:fixed;display:flex;flex-direction:column}
#top{padding:16px 20px;display:flex;flex-direction:column;gap:6px;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5;
  background:linear-gradient(180deg,rgba(10,5,6,.92),rgba(10,5,6,.7));backdrop-filter:blur(14px)}
.brand{display:flex;align-items:center;gap:9px;font-weight:700;font-size:16px;letter-spacing:-.01em}
.sub{font-size:12.5px;color:var(--text-2)}.mode{text-transform:uppercase;font-size:11px;letter-spacing:.06em;color:var(--text-3)}
#legend{display:flex;flex-wrap:wrap;gap:12px;margin-top:4px;font-size:12px;color:var(--text-2)}
#legend b{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:middle}
#legend .cov{margin-left:auto;color:var(--text-3)}
#stage{position:relative;flex:1;overflow:auto;padding:28px 24px 80px}
#links{position:absolute;inset:0;width:100%;height:100%;pointer-events:none}
#nodes{position:relative}
.node{position:absolute;width:118px;transform:translate(-50%,-50%);display:flex;flex-direction:column;align-items:center;gap:8px;cursor:pointer}
.orb{width:66px;height:66px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:15px;color:#fff;
  background:radial-gradient(120% 120% at 50% 0%,color-mix(in srgb,var(--c) 70%,#fff 0%) 0%,color-mix(in srgb,var(--c) 85%,#000 35%) 72%);box-shadow:var(--orb-edge),0 0 22px -4px var(--c);position:relative}
.orb .seq{position:absolute;top:-6px;left:-6px;background:var(--bg2);color:var(--text-2);border:1px solid var(--line);border-radius:999px;min-width:19px;height:19px;padding:0 5px;font-size:11px;display:flex;align-items:center;justify-content:center}
.node .lbl{font-size:11.5px;line-height:1.25;text-align:center;color:var(--text);max-width:118px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;text-shadow:0 1px 3px #000}
.node.sel .orb{outline:2px solid #fff;outline-offset:3px}
.node .cat{font-size:10px;color:var(--text-3);font-family:var(--mono)}
.link{fill:none;stroke:var(--line);stroke-width:2}
.c-proven{--c:var(--proven)}.c-held{--c:var(--held)}.c-blocked{--c:var(--blocked)}.c-error{--c:var(--error)}.c-pending{--c:var(--pending)}
#panel{position:fixed;top:0;right:0;height:100%;width:min(420px,92vw);padding:20px;overflow:auto;z-index:10;
  background:var(--glass);backdrop-filter:blur(26px) saturate(1.5);box-shadow:var(--glass-edge);border-left:1px solid var(--line)}
#close{position:absolute;top:12px;right:14px;background:none;border:none;color:var(--text-2);font-size:24px;line-height:1;cursor:pointer}
#panel h2{font-size:17px;margin:4px 40px 4px 0;letter-spacing:-.01em}
#panel .tag{display:inline-block;margin:0 6px 6px 0;padding:3px 9px;border-radius:999px;font-size:11.5px;background:rgba(255,80,90,.12);color:var(--text-2);border:1px solid var(--line)}
#panel .tag.out{color:#fff;background:color-mix(in srgb,var(--c) 32%,transparent);border-color:color-mix(in srgb,var(--c) 50%,transparent)}
#panel h3{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--text-3);margin:18px 0 6px}
#panel pre{white-space:pre-wrap;word-break:break-word;background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:12px;padding:11px 13px;font-family:var(--mono);font-size:12px;color:var(--text);margin:0}
#panel p{margin:0;line-height:1.5;color:var(--text-2)}
#empty{color:var(--text-3);text-align:center;margin-top:40px}
@media (max-width:620px){.node{width:92px}.orb{width:56px;height:56px}}
"""

_JS = r"""
const NODES=document.getElementById('nodes'),SVG=document.getElementById('links'),STAGE=document.getElementById('stage');
const PANEL=document.getElementById('panel'),PBODY=document.getElementById('pbody');
const OUT={succeeded:['Vulnerability proven','c-proven'],failed:['App withstood','c-held'],blocked:['Blocked / rejected','c-blocked'],error:['Could not run','c-error'],pending:['Not run yet','c-pending']};
function esc(s){const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML;}
function cls(o){return (OUT[o]||OUT.pending)[1];}
// legend + coverage
(function(){const L=document.getElementById('legend');
  for(const [outcome,colour] of [['succeeded','proven'],['failed','held'],['blocked','blocked'],['error','error']]){
    const s=document.createElement('span');s.innerHTML='<b style="background:var(--'+colour+')"></b>'+esc(OUT[outcome][0]);L.appendChild(s);}
  const c=DATA.coverage.counts;const cov=document.createElement('span');cov.className='cov';
  cov.textContent='OWASP: '+c.proven+' proven · '+c.attempted+' attempted · '+c.not_applicable+' n/a · '+c.not_attempted+' not attempted';L.appendChild(cov);})();
const steps=DATA.steps;
if(!steps.length){document.getElementById('empty').hidden=false;}
let positions=[];
function layout(){
  NODES.innerHTML='';positions=[];
  const W=STAGE.clientWidth-48;const cell=140, perRow=Math.max(1,Math.floor(W/cell));const rowH=150;
  steps.forEach((s,i)=>{
    const row=Math.floor(i/perRow);let col=i%perRow;if(row%2===1)col=perRow-1-col; // serpentine so the path reads continuously
    const x=24+col*cell+cell/2, y=40+row*rowH+33;
    positions.push({x,y});
    const n=document.createElement('div');n.className='node '+cls(s.outcome);n.style.left=x+'px';n.style.top=y+'px';n.dataset.i=i;
    const cat=(s.owasp&&s.owasp.length?s.owasp.join(' '):(s.attack_class||s.kind));
    n.innerHTML='<div class="orb"><span class="seq">'+s.seq+'</span>'+esc((s.owasp&&s.owasp[0])||s.kind[0].toUpperCase())+'</div>'+
      '<div class="lbl">'+esc(s.summary||s.kind)+'</div><div class="cat">'+esc(cat)+'</div>';
    n.addEventListener('click',()=>open(i));
    NODES.appendChild(n);
  });
  const rows=Math.ceil(steps.length/perRow);NODES.style.height=(40+rows*rowH)+'px';
  drawLinks();
}
function drawLinks(){
  SVG.innerHTML='';const ns='http://www.w3.org/2000/svg';
  for(let i=0;i<positions.length-1;i++){const a=positions[i],b=positions[i+1];
    const p=document.createElementNS(ns,'path');const my=(a.y+b.y)/2;
    p.setAttribute('d','M'+a.x+','+(a.y+34)+' C'+a.x+','+my+' '+b.x+','+my+' '+b.x+','+(b.y-34));
    p.setAttribute('class','link');SVG.appendChild(p);}
}
function open(i){const s=steps[i];const [lab,c]=OUT[s.outcome]||OUT.pending;
  document.querySelectorAll('.node.sel').forEach(e=>e.classList.remove('sel'));
  const node=NODES.querySelector('[data-i="'+i+'"]');if(node)node.classList.add('sel');
  let h='<h2>Step '+s.seq+' · '+esc(s.summary||s.kind)+'</h2>';
  h+='<div><span class="tag out '+c+'" style="--c:var(--'+c.slice(2)+')">'+esc(lab)+'</span>';
  h+='<span class="tag">'+esc(s.kind)+'</span><span class="tag">'+esc(s.approval)+'</span>';
  (s.owasp||[]).forEach(o=>h+='<span class="tag">'+esc(o)+'</span>');h+='</div>';
  h+='<h3>Action</h3><pre>'+esc(s.action)+'</pre>';
  if(s.detail){h+='<h3>Evidence / result</h3><p>'+esc(s.detail)+'</p>';}
  PBODY.innerHTML=h;PANEL.hidden=false;
}
document.getElementById('close').addEventListener('click',()=>{PANEL.hidden=true;document.querySelectorAll('.node.sel').forEach(e=>e.classList.remove('sel'));});
document.addEventListener('keydown',e=>{if(e.key==='Escape')document.getElementById('close').click();});
layout();window.addEventListener('resize',layout);
"""
