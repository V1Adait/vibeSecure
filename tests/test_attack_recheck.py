"""The red team's recheck of the scan's fixed findings: only review findings with an attack hypothesis whose file changed
since the scan, steps tagged with a listed id only, each finding's state decided by code, and the scan's report never
touched."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vibesecure.attack import prompts, recheck
from vibesecure.attack.actions import Actions
from vibesecure.attack.gate import Gate
from vibesecure.attack.graph import attack_graph_data
from vibesecure.attack.ledger import Ledger
from vibesecure.cache import snapshot
from vibesecure.schema.attack import ActionKind, Approval, AttackMode, AttackScope, Outcome
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id


def _finding(file: str, layer: Layer = Layer.L2, attack: str | None = "send another user's id to /api/notes/:id") -> dict[str, Any]:
    ev = Evidence(file=file, start_line=3, end_line=3, span=SyntaxSpan(node_type="text_range", start_col=1, end_col=2), extraction_method="t")
    check = "review.a01" if layer is Layer.L2 else "vibesecure.js.xss"
    attrs: dict[str, Any] = {"owasp": ["A01"], **({"attack": attack} if attack else {})}
    return Finding(id=stable_finding_id(check, file, [file]), check_id=check, layer=layer, severity=Severity.HIGH, confidence=0.8,
                   title=f"IDOR in {file}", message="m", source_tool="t", evidence=ev, node_ids=[file], fix_type=FixType.GENERATED,
                   attrs=attrs).model_dump(mode="json")  # fmt: skip


@pytest.fixture
def scan_dir(tmp_path: Path) -> Path:
    repo = tmp_path / "app"
    repo.mkdir()
    for name in ("notes.ts", "chat.ts", "admin.ts", "page.ts"):
        (repo / name).write_text(f"// {name}\n", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    findings = [_finding("notes.ts"), _finding("chat.ts"), _finding("admin.ts", attack=None), _finding("page.ts", layer=Layer.L0, attack=None)]
    report = {"findings": findings}
    (out / "report.json").write_text(json.dumps(report), encoding="utf-8")
    snapshot.record(out, repo)
    (repo / "notes.ts").write_text("// notes.ts, fixed\n", encoding="utf-8")  # someone fixed this one
    return out


def _ids(scan_dir: Path) -> dict[str, str]:
    return {i["file"]: i["id"] for i in recheck.from_scan(scan_dir) or []}


def test_only_review_findings_with_a_hypothesis_are_listed_and_only_changed_files_are_rechecked(scan_dir: Path) -> None:
    items = recheck.from_scan(scan_dir)
    assert items is not None
    assert {i["file"]: i["changed"] for i in items} == {"notes.ts": True, "chat.ts": False}  # no hypothesis, or a scanner's: left out
    assert items[0]["attack"].startswith("send another user's id")
    assert recheck.from_scan(scan_dir.parent / "nothing") is None


def test_a_run_saves_the_list_and_counts_what_to_recheck(scan_dir: Path, tmp_path: Path) -> None:
    attack = tmp_path / "attack"
    attack.mkdir()
    assert recheck.for_attack(scan_dir, attack) == 1 and len(recheck.load(attack)) == 2
    assert recheck.for_attack(None, attack) is None
    assert "Recheck: 1 of the scan's review findings" in prompts.recheck_line(1)
    assert "nothing to recheck" in prompts.recheck_line(0) and "no scan findings" in prompts.recheck_line(None)


def test_a_step_can_only_be_tagged_with_a_finding_to_recheck(scan_dir: Path, tmp_path: Path) -> None:
    led = Ledger.create(tmp_path / "attack", target_url="http://127.0.0.1:9", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
    recheck.for_attack(scan_dir, led.path.parent)
    act = Actions(Gate(led, AttackMode.MANUAL, approver=lambda s: False), tmp_path)
    ids = _ids(scan_dir)
    with pytest.raises(ValueError, match="not a finding to recheck"):
        act.http_request("GET", "http://127.0.0.1:9/x", finding="invented")
    with pytest.raises(ValueError, match="not a finding to recheck"):
        act.http_request("GET", "http://127.0.0.1:9/x", finding=ids["chat.ts"])  # its file did not change
    res = act.http_request("GET", "http://127.0.0.1:9/api/notes/7", finding=ids["notes.ts"])
    assert res["blocked"] and led.run.steps[0].finding == ids["notes.ts"]


def test_code_decides_each_findings_state_from_its_steps(scan_dir: Path, tmp_path: Path) -> None:
    led = Ledger.create(tmp_path / "attack", target_url="http://x", scope=AttackScope.REPO, mode=AttackMode.AUTO)
    recheck.for_attack(scan_dir, led.path.parent)
    items = recheck.load(led.path.parent)
    fid = _ids(scan_dir)["notes.ts"]

    def state() -> str:
        return {r["file"]: r["state"] for r in recheck.states(led.run, items)}["notes.ts"]

    assert state() == "not_rechecked"
    s1 = led.add(ActionKind.REQUEST, "try", "GET http://x/api/notes/7", approval=Approval.REJECTED, outcome=Outcome.BLOCKED, finding=fid)
    assert state() == "not_rechecked"  # a rejected step never ran
    led.update(s1.id, approval=Approval.AUTO, outcome=Outcome.UNCONFIRMED)
    assert state() == "held"  # ran, nothing proven
    led.add(ActionKind.REQUEST, "control", "GET http://x/api/notes/99", approval=Approval.AUTO, outcome=Outcome.SUCCEEDED, finding=fid,
            control_for=s1.id)  # fmt: skip
    assert state() == "held"  # a control step never counts
    led.add(ActionKind.REQUEST, "again", "GET http://x/api/notes/8", approval=Approval.AUTO, outcome=Outcome.SUCCEEDED, finding=fid)
    assert state() == "still_reproduces"
    rows = recheck.states(led.run, items)
    assert [r["state"] for r in rows] == ["still_reproduces", "not_fixed_yet"]  # still reproducing first
    data = attack_graph_data(led.run, led.path.parent)
    assert [r["state"] for r in data["rechecks"]] == ["still_reproduces", "not_fixed_yet"] and len(data["rechecks"][0]["steps"]) == 2


def test_the_scans_report_is_never_changed(scan_dir: Path, tmp_path: Path) -> None:
    before = (scan_dir / "report.json").read_bytes()
    led = Ledger.create(tmp_path / "attack", target_url="http://x", scope=AttackScope.REPO, mode=AttackMode.AUTO)
    recheck.for_attack(scan_dir, led.path.parent)
    led.add(ActionKind.REQUEST, "again", "GET http://x/a", approval=Approval.AUTO, outcome=Outcome.SUCCEEDED, finding=_ids(scan_dir)["notes.ts"])
    attack_graph_data(led.run, led.path.parent)
    assert (scan_dir / "report.json").read_bytes() == before
