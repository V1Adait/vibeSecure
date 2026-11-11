"""The map and what is laid on it: HTTP calls matched to routes, the parts tree, flows, the page, and answers applied with no rescan."""

import json
from pathlib import Path

from tests.test_registry_check import l0_for
from vibesecure.cli.apply import apply_answers
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.httpcalls import HttpCall, RouteRef, extract_calls, match_calls
from vibesecure.l1.pipeline import L1Result, run_l1
from vibesecure.l1.review import answer, load_pending, write_pending
from vibesecure.l2 import run_review
from vibesecure.report.html import build_html
from vibesecure.report.json_report import write_outputs
from vibesecure.report.map_view import compose, load_view
from vibesecure.report.verdict import combined_verdict

API = '''from fastapi import FastAPI
from server.tasks import run_task

app = FastAPI()


@app.post("/run")
def run(body):
    return run_task(body.cmd)
'''
TASKS = '''import subprocess


def run_task(cmd):
    return subprocess.run(cmd, shell=True)
'''
CLIENT = '''export async function start(cmd) {
  return fetch("/run", { method: "POST", body: cmd });
}

export async function weather() {
  return fetch("https://api.openweathermap.org/v1/now");
}
'''
FILES = {"server/__init__.py": "", "server/api.py": API, "server/tasks.py": TASKS, "web/client.js": CLIENT, "tests/test_api.py": "def test_x():\n    assert True\n"}


def make(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "repo"
    for rel, text in FILES.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return root, tmp_path / "out"


def scan(root: Path, out: Path) -> L1Result:
    out.mkdir(parents=True, exist_ok=True)
    files = list_files(root)
    store = SqliteGraphStore(out / "graph.db")
    l1 = run_l1(root, files, store, None, fetch=None)
    l0 = l0_for(files)
    l2 = run_review(store, root, AnswerStore.in_dir(out), None, l1.floorplan)
    store.close()
    write_pending(out, root, l2.pending, None)
    verdict = combined_verdict(l0, l2, [], [], pending=len(l2.pending))
    write_outputs(out, root, verdict, l0, l1, l2, l2.pending)
    return l1


# --------------------------------------------------------------------------- calls and routes


def test_a_request_is_matched_to_the_route_it_reaches_and_an_outside_host_is_not_a_route() -> None:
    calls, hosts = extract_calls(CLIENT)
    assert [(c.path, c.method) for c in calls] == [("/run", "POST")] and [h for h, _ in hosts] == ["api.openweathermap.org"]
    routes = [RouteRef("server/api.py", "POST", "/run", 7), RouteRef("server/api.py", "GET", "/runs/{id}", 12)]
    [hit] = match_calls({"web/client.js": calls}, routes)
    assert (hit.source, hit.target, hit.path) == ("web/client.js", "server/api.py", "/run")
    assert match_calls({"web/client.js": [HttpCall("/nothing", "GET", 1)]}, routes) == []


# --------------------------------------------------------------------------- the map


def test_the_map_has_the_parts_the_connections_the_ways_in_and_a_flow_from_a_route_to_the_dangerous_call(tmp_path: Path) -> None:
    root, out = make(tmp_path)
    plan = scan(root, out).floorplan
    parts = {p["id"]: p for p in plan["parts"]}
    assert plan["root"] in parts and parts["server/api.py"]["parent"] == "dir:server" and parts["server/api.py"]["entry"] == ["routes"]
    assert parts["server/tasks.py"]["operations"] == {"shell": 1} and "runs commands" in parts["server/tasks.py"]["summary"]
    edges = {(e["source"], e["target"], e["kind"]) for e in plan["edges"]}
    assert ("server/api.py", "server/tasks.py", "imports") in edges and ("web/client.js", "server/api.py", "request") in edges
    assert any(x["kind"] == "host" and x["label"] == "api.openweathermap.org" for x in plan["externals"])
    [flow] = [f for f in plan["flows"] if f["steps"][0]["node"] == "server/api.py"]
    assert [s["node"] for s in flow["steps"]] == ["server/api.py", "server/tasks.py"] and "subprocess.run" in flow["steps"][-1]["note"]
    assert plan["stats"]["routes"] == 1 and plan["stats"]["requests"] == 1


def test_the_map_is_the_same_on_every_scan(tmp_path: Path) -> None:
    root, out = make(tmp_path)
    first = json.dumps(scan(root, out).floorplan, sort_keys=True)
    assert first == json.dumps(scan(root, tmp_path / "again").floorplan, sort_keys=True)


# --------------------------------------------------------------------------- the page


def test_findings_roll_up_onto_the_parts_that_hold_the_file_and_hostile_text_cannot_leave_the_data() -> None:
    plan = {"root": "dir:.", "name": "n", "parts": [
        {"id": "dir:.", "kind": "folder", "path": ".", "parent": "", "label": "n"}, {"id": "dir:a", "kind": "folder", "path": "a", "parent": "dir:.", "label": "a"},
        {"id": "a/x.py", "kind": "file", "path": "a/x.py", "parent": "dir:a", "label": "x.py"}], "edges": [], "flows": [], "externals": []}  # fmt: skip
    hostile = "</script><script>alert(1)</script>"
    findings = [{"id": "f1", "severity": "high", "title": hostile, "evidence": {"file": "a/x.py", "start_line": 3}, "check_id": "c", "source_tool": "t"},
                {"id": "f2", "severity": "low", "title": "t", "evidence": {"file": "a/x.py", "start_line": 4}, "check_id": "c", "source_tool": "t"}]  # fmt: skip
    view = compose(plan, findings, {"dir:a": ("Server code", "Handles requests.")})
    parts = {p["id"]: p for p in view["parts"]}
    assert parts["dir:."]["findings"] == {"high": 1, "low": 1} and parts["dir:a"]["worst"] == "high" and parts["dir:a"]["name"] == "Server code"
    page = build_html(view, "n")
    assert "</script><script>alert(1)" not in page and "\\u003c/script\\u003e" in page and "Content-Security-Policy" in page


# --------------------------------------------------------------------------- answers, applied with no new scan


def test_an_answer_becomes_a_finding_on_the_map_with_no_rescan(tmp_path: Path) -> None:
    root, out = make(tmp_path)
    scan(root, out)
    _, items = load_pending(out)
    area = next(i for i in items if i["kind"] == "assumptions" and i["id"] == "assume:entry:server/api.py")
    assumption = {
        "statement": "the command comes from a trusted caller", "relied_on_quote": "return run_task(body.cmd)", "holds_if": "only trusted callers reach the route",
        "breaks_if": "anyone can post to /run", "verdict": "violable", "attack": "post a command that the server runs in a shell",
        "step_quotes": ["return run_task(body.cmd)"], "weakness": "command injection", "severity": "critical", "confidence": 0.9,
    }  # fmt: skip
    assert "refute item" in answer(out, area["id"], {"map": "a caller posts a command", "assumptions": [assumption]})
    waiting = apply_answers(out)
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["assumptions"]["claims"][0]["state"] == "awaiting_refutation" and not [f for f in report["findings"] if f["check_id"] == "assumption-violated"]
    refute = next(i for i in load_pending(out)[1] if i["kind"] == "refute")
    answer(out, refute["id"], {"refuted": False, "stopping_quote": ""})
    done = apply_answers(out)
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    [finding] = [f for f in report["findings"] if f["check_id"] == "assumption-violated"]
    assert finding["severity"] in ("high", "critical") and finding["evidence"]["file"] == "server/api.py" and any(sv in done["counts"] for sv in ("critical", "high"))
    assert waiting["waiting"] >= 1
    view = load_view(out)
    assert view is not None and view["review"]["claims"][0]["state"] == "confirmed" and view["counts"]
    api = next(p for p in view["parts"] if p["id"] == "server/api.py")
    assert api["worst"] in ("high", "critical")  # the finding shows on the file's bubble
    assert "assumption-violated" in (out / "graph.html").read_text(encoding="utf-8")
    write_pending(out, root, [], None)  # a later queue never loses what was answered
    assert AnswerStore.in_dir(out).get(area["id"], "assumptions") is not None


# --------------------------------------------------------------------------- floorplan's graph format


def test_the_map_becomes_floorplans_graph_with_systems_files_links_and_flows(tmp_path: Path) -> None:
    from vibesecure.report.floorplan_graph import build_graph

    root, out = make(tmp_path)
    scan(root, out)
    view = load_view(out)
    assert view is not None
    graph = build_graph(view)
    assert graph["schema"] == "floorplan/graph@1" and {n["id"] for n in graph["nodes"]} >= {"server", "web", "tests"}
    owner = {f["p"]: f["n"] for f in graph["files"]}
    assert owner["server/api.py"] == "server" and owner["web/client.js"] == "web"
    links = {(link["a"], link["b"], link["k"]) for link in graph["links"]}
    assert ("f:server/api.py", "f:server/tasks.py", "import") in links and ("f:web/client.js", "f:server/api.py", "http") in links
    assert any(n["kind"] == "external" and n["hosts"] == ["api.openweathermap.org"] for n in graph["nodes"])
    assert [s["ref"] for s in graph["flows"][0]["steps"]] == ["f:server/api.py", "f:server/tasks.py"]
    assert any(r["f"] == "server/api.py" and r["p"] == "/run" for r in graph["routes"])
