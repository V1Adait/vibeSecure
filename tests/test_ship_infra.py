"""Ship's infrastructure items (2026-11-20, option B): I1 from OSV hits the agent refutes or confirms, I3, I5, I6 by code."""

from __future__ import annotations

from pathlib import Path

from vibesecure.improve import infra
from vibesecure.improve.code_checks import Repo
from vibesecure.l0.coverage import list_files
from vibesecure.l0.osv_scanner import parse_osv
from vibesecure.schema.finding import Finding
from vibesecure.schema.ship import DependencyVerdict, ItemState


def _repo(tmp_path: Path, files: dict[str, str]) -> Repo:
    root = tmp_path / "app"
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return Repo(root, list_files(root))


def _osv(packages: list[tuple[str, str, list[str]]]) -> list[Finding]:
    """(name, CVSS score, dependency groups) -> OSV findings, through our real parser."""
    raw = {"results": [{"source": {"path": "/r/package-lock.json"}, "packages": [
        {"package": {"name": n, "version": "1.0.0", "ecosystem": "npm"}, "dependency_groups": groups,
         "vulnerabilities": [{"id": f"GHSA-{n}", "summary": "bad"}],
         "groups": [{"ids": [f"GHSA-{n}"], "max_severity": cvss}]}
        for n, cvss, groups in packages
    ]}]}  # fmt: skip
    return parse_osv(raw, "/r").findings


def test_only_critical_and_high_production_hits_reach_the_agent() -> None:
    found = _osv([("express", "9.1", []), ("jest", "9.8", ["dev"]), ("qs", "5.0", []), ("lodash", "7.5", ["dev", "prod"])])
    assert {str(f.attrs["package"]) for f in infra.osv_hits(found)} == {"express", "lodash"}


def test_a_hit_blocks_only_when_confirmed_is_dropped_when_refuted_and_warns_otherwise() -> None:
    hits = infra.osv_hits(_osv([("express", "9.1", []), ("ws", "8.0", [])]))
    express, ws = hits
    quote = [{"file": "server.js", "quote": "const express = require('express')"}]
    unsettled = infra.i1(True, hits)
    assert unsettled.state is ItemState.FAILED and not unsettled.blocks
    confirmed = infra.i1(True, hits, [DependencyVerdict.model_validate(
        {"finding": express.id, "verdict": "confirmed", "reason": "the server is built on it", "quotes": quote})])
    assert confirmed.blocks and "1 vulnerable package" in confirmed.reason
    both_refuted = infra.i1(True, hits, [
        DependencyVerdict.model_validate({"finding": f.id, "verdict": "refuted", "reason": "only a test imports it",
                                          "quotes": [{"file": "test/a.test.js", "quote": "require('x')"}]}) for f in (express, ws)
    ])  # fmt: skip
    assert both_refuted.state is ItemState.PASSED and all(o.startswith("refuted") for o in both_refuted.observations)
    assert infra.i1(False, []).state is ItemState.NOT_CHECKED
    assert infra.i1(True, []).state is ItemState.PASSED


def test_i3_wants_a_pinned_base_and_a_non_root_user(tmp_path: Path) -> None:
    bad = _repo(tmp_path / "a", {"Dockerfile": "FROM node:latest AS build\nRUN npm ci\nFROM build\nUSER root\n"})
    r = infra.i3(bad)
    assert r.state is ItemState.FAILED and "not pinned" in r.reason and "root" in r.reason
    good = _repo(tmp_path / "b", {"Dockerfile": "FROM node:20.11-slim AS build\nFROM gcr.io/distroless/nodejs20@sha256:" + "a" * 64 + "\nUSER 1000\n"})
    assert infra.i3(good).state is ItemState.PASSED
    assert infra.i3(_repo(tmp_path / "c", {"a.py": ""})).state is ItemState.NOT_APPLICABLE


INJECTABLE = """on:
  issues:
    types: [opened]
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "New issue"
          echo "${{ github.event.issue.title }}"
      - uses: actions/checkout@v4
"""

TARGET = """on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""

SAFE = """on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: echo "${{ github.sha }}"
        env:
          TITLE: ${{ github.event.head_commit.message }}
"""


def test_i5_finds_script_injection_and_pull_request_target_misuse(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {".github/workflows/greet.yml": INJECTABLE, ".github/workflows/pr.yml": TARGET})
    r = infra.i5(repo)
    assert r.state is ItemState.FAILED and r.blocks
    assert {q.file for q in r.quotes} == {".github/workflows/greet.yml", ".github/workflows/pr.yml"}
    # event text passed through env, not pasted into the script, is the safe way
    assert infra.i5(_repo(tmp_path / "s", {".github/workflows/ci.yml": SAFE})).state is ItemState.PASSED
    assert infra.i5(_repo(tmp_path / "n", {"a.py": ""})).state is ItemState.NOT_APPLICABLE


def test_i6_wants_commit_pins_and_a_permissions_block(tmp_path: Path) -> None:
    r = infra.i6(_repo(tmp_path, {".github/workflows/greet.yml": INJECTABLE}))
    assert r.state is ItemState.FAILED and not r.blocks
    assert "actions/checkout@v4 is not pinned" in r.reason and "no permissions block" in r.reason
    assert infra.i6(_repo(tmp_path / "s", {".github/workflows/ci.yml": SAFE})).state is ItemState.PASSED


def test_ship_runs_osv_alone_and_a_failed_download_is_not_checked(tmp_path: Path) -> None:
    from vibesecure.l0.binaries import DownloadFailed

    def no_network(url: str, dest: Path) -> None:
        raise DownloadFailed("network disabled in tests")

    repo = _repo(tmp_path, {"package.json": "{}"})
    result = infra.run_osv(repo.root, tmp_path / "work", tmp_path / "cache", fetch=no_network)
    assert [r.tool for r in result.runs] == ["osv-scanner"]
    assert not infra.osv_ran(result)
    assert infra.i1(infra.osv_ran(result), infra.osv_hits(result.findings)).state is ItemState.NOT_CHECKED


def test_a_refutation_is_doubted_while_shipped_code_still_names_the_package(tmp_path: Path) -> None:
    hits = infra.osv_hits(_osv([("left-pad", "9.1", []), ("jest-x", "9.1", []), ("ghost", "9.1", []), ("left_over", "9.1", [])]))
    repo = _repo(tmp_path, {
        "src/app.js": "const pad = require('left-pad')\n",          # shipped code names it
        "tests/a.test.js": "require('jest-x')\n",                     # only a test names it
        "setup.py": "import left_over\n",                             # build tooling names it
        "src/other.js": "console.log('nothing here')\n",
    })  # fmt: skip

    def refuted(f: Finding) -> DependencyVerdict:
        return DependencyVerdict.model_validate({"finding": f.id, "verdict": "refuted", "reason": "unused",
                                                 "quotes": [{"file": "src/other.js", "quote": "console.log('nothing here')"}]})  # fmt: skip

    verdicts = [refuted(f) for f in hits]
    doubted = infra.refutations_code_can_doubt(hits, verdicts, repo)
    names = {str(f.attrs["package"]) for f in hits if any(v.finding == f.id for v in doubted)}
    assert names == {"left-pad"}  # jest-x (test only), left_over (build only) and ghost (never named) stay refuted
    confirmed = verdicts[0].model_copy(update={"verdict": "confirmed"})
    assert infra.refutations_code_can_doubt(hits, [confirmed], repo) == []  # only refutations are doubted
