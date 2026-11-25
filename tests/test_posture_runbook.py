"""Posture's incident runbook: keys by name only (never a value), Ship's kill-switch answer, and the agent's switches and
key services kept only with quotes code finds."""

from __future__ import annotations

import json
from pathlib import Path

from vibesecure.improve import code_checks as cc
from vibesecure.improve import runbook
from vibesecure.l0.coverage import list_files
from vibesecure.l0.gitleaks import parse_gitleaks
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.posture import AIBOM, AIComponent, AIKind

VALUE = "sk-proj-THIS_VALUE_MUST_NEVER_APPEAR"


def _repo(tmp_path: Path, files: dict[str, str]) -> cc.Repo:
    root = tmp_path / "app"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return cc.Repo(root, list_files(root))


FILES = {
    ".env.local": f"OPENAI_API_KEY={VALUE}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=eyJ\nSTRIPE_SECRET=x\nPORT=3000\n",
    "app/route.ts": "const key = process.env.OPENAI_API_KEY;\nif (process.env.AI_ENABLED !== 'true') return off();\n",
    "worker.py": 'token = os.getenv("GITHUB_TOKEN")\nload = dotenv("NOT_A_KEY_TOKEN_IGNORED_HERE")\n',
}


def test_env_keys_are_names_only_from_code_and_env_files(tmp_path: Path) -> None:
    keys = {k.name: k for k in runbook.env_keys(_repo(tmp_path, FILES))}
    assert sorted(keys) == ["GITHUB_TOKEN", "OPENAI_API_KEY", "STRIPE_SECRET"]  # the anon key and PORT are not secrets
    assert keys["OPENAI_API_KEY"].used_in[0].quote == "process.env.OPENAI_API_KEY" and keys["OPENAI_API_KEY"].file == "app/route.ts"
    assert keys["STRIPE_SECRET"].file == ".env.local" and keys["STRIPE_SECRET"].used_in == []  # declared, never read
    assert VALUE not in json.dumps([k.model_dump() for k in keys.values()])


def test_gitleaks_keys_and_ships_kill_switch(tmp_path: Path) -> None:
    item = {"File": "config.py", "RuleID": "openai-api-key", "Description": "d", "StartLine": 1, "EndLine": 1,
            "StartColumn": 1, "EndColumn": 9, "Commit": "a" * 40}  # fmt: skip
    leaks = parse_gitleaks([item], "/r", in_history=True).findings
    a11 = {"state": "passed", "reason": "AI_ENABLED gates the chat route", "quotes": [{"file": "app/route.ts", "quote": "x"}]}
    book = runbook.from_code(_repo(tmp_path, FILES), leaks, {"A11": a11})
    g = book.keys[0]
    assert g.source == "gitleaks" and g.in_history and g.rotate_at == "https://platform.openai.com/api-keys"
    assert book.kill_switch == {"state": "passed", "reason": "AI_ENABLED gates the chat route"}
    assert book.switches[0].by == "code" and book.switches[0].exists
    assert runbook.from_code(_repo(tmp_path / "b", {"a.py": "x"}), [], None).kill_switch is None


def test_the_agents_switches_and_key_services_need_checked_quotes(tmp_path: Path) -> None:
    repo = _repo(tmp_path, FILES)
    book = runbook.from_code(repo, [], None)
    raw = {"switches": [
        {"feature": "chat", "how": "Set AI_ENABLED to false.", "exists": True, "quotes": [{"file": "app/route.ts", "quote": "if (process.env.AI_ENABLED !== 'true') return off();"}]},
        {"feature": "summaries", "how": "Nothing turns it off.", "exists": False, "quotes": [{"file": "app/route.ts", "quote": "summarize()"}]},
        {"feature": "", "how": "x", "quotes": []}],
        "keys": [
        {"name": "OPENAI_API_KEY", "service": "OpenAI", "quotes": [{"file": "app/route.ts", "quote": "const key = process.env.OPENAI_API_KEY;"}]},
        {"name": "GITHUB_TOKEN", "service": "GitHub", "quotes": [{"file": "app/route.ts", "quote": "const key = process.env.OPENAI_API_KEY;"}]},
        {"name": "INVENTED_KEY", "service": "x", "quotes": [{"file": "app/route.ts", "quote": "const key = process.env.OPENAI_API_KEY;"}]}]}  # fmt: skip
    out = runbook.check(raw, book, QuoteRepo(repo.root, [], None))
    assert [(s.feature, s.exists, s.by) for s in out.switches] == [("chat", True, "agent")]
    keys = {k.name: k for k in out.keys}
    assert keys["OPENAI_API_KEY"].service == "OpenAI" and len(keys["OPENAI_API_KEY"].used_in) == 2
    assert keys["GITHUB_TOKEN"].service == ""  # its quote does not name it
    assert [d["reason"] for d in out.dropped] == ["the quote is not in app/route.ts", "it needs a quote of the code",
                                                 "the quote does not name the key", "not a key code listed"]  # fmt: skip
    assert runbook.check("nonsense", book, QuoteRepo(repo.root, [], None)) == book


def test_context_lists_env_key_names_and_ai_features() -> None:
    bom = AIBOM(components=[AIComponent(kind=AIKind.MODEL, name="gpt-4o-mini", by="code"),
                            AIComponent(kind=AIKind.LIBRARY, name="ai", by="agent")])  # fmt: skip
    from vibesecure.schema.posture import Runbook, RunbookKey

    book = Runbook(keys=[RunbookKey(name="OPENAI_API_KEY", source="env"), RunbookKey(name="openai-api-key (abc)", source="gitleaks")])
    ctx = runbook.context(book, bom)
    assert ctx["keys"] == ["OPENAI_API_KEY"] and ctx["ai_features"] == [{"kind": "model", "name": "gpt-4o-mini"}]
