"""Ship's code-settled items (step 4): each has a repository that should fail it and one that should pass. Env files are
read for names only: no value may appear in a result."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from vibesecure.improve import code_checks as cc
from vibesecure.l0.coverage import list_files
from vibesecure.l0.gitleaks import parse_gitleaks
from vibesecure.schema.ship import ItemState, RotationMark

VALUE = "sk-proj-THIS_VALUE_MUST_NEVER_APPEAR"


def _repo(tmp_path: Path, files: dict[str, str]) -> cc.Repo:
    root = tmp_path / "app"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    root.mkdir(exist_ok=True)
    return cc.Repo(root, list_files(root))


def _leak(file: str, history: bool, rule: str = "openai-api-key") -> list:  # type: ignore[type-arg]
    item = {"File": file, "RuleID": rule, "Description": "OpenAI API key", "StartLine": 1, "EndLine": 1,
            "StartColumn": 1, "EndColumn": 9, "Commit": "a" * 40 if history else ""}  # fmt: skip
    return parse_gitleaks([item], "/r", in_history=history).findings


def test_w2_and_a1_fail_on_browser_exposed_secrets_and_keep_no_value(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {
        ".env.local": f"NEXT_PUBLIC_OPENAI_API_KEY={VALUE}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=eyJ...\nSECRET=x\n",
        "src/chat.ts": "const c = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY, dangerouslyAllowBrowser: true })",
    })  # fmt: skip
    w2, a1 = cc.w2(repo, [], True), cc.a1(repo)
    assert w2.state is ItemState.FAILED and w2.blocks
    assert [q.quote for q in w2.quotes] == ["NEXT_PUBLIC_OPENAI_API_KEY"]  # the anon key is meant to be public
    assert a1.state is ItemState.FAILED and len(a1.quotes) == 2
    assert VALUE not in w2.model_dump_json() + a1.model_dump_json()


def test_w2_and_a1_pass_when_only_public_values_reach_the_browser(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {
        ".env": "OPENAI_API_KEY=x\nVITE_STRIPE_PUBLISHABLE_KEY=pk\n",
        "server/ai.py": "client = OpenAI(api_key=os.environ['OPENAI_API_KEY'])",
    })  # fmt: skip
    assert cc.w2(repo, [], True).state is ItemState.PASSED
    assert cc.a1(repo).state is ItemState.PASSED


def test_w2_fails_on_a_secret_gitleaks_found_in_built_files(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"src/a.ts": "x"})
    assert cc.w2(repo, _leak("dist/assets/index.js", history=False), True).state is ItemState.FAILED
    assert cc.w2(repo, _leak("server/config.py", history=False), True).state is ItemState.PASSED


def test_w3_fails_when_the_image_copies_env_and_passes_with_a_dockerignore(tmp_path: Path) -> None:
    bad = _repo(tmp_path / "a", {"Dockerfile": "FROM node:20\nCOPY . .\n", ".env": "A=1\n"})
    assert cc.w3(bad).state is ItemState.FAILED and not cc.w3(bad).blocks  # warns
    good = _repo(tmp_path / "b", {"Dockerfile": "FROM node:20\nCOPY . .\n", ".dockerignore": "node_modules\n.env*\n"})
    assert cc.w3(good).state is ItemState.PASSED
    explicit = _repo(tmp_path / "c", {"Dockerfile": "FROM node:20\nCOPY .env /app/.env\n"})
    assert cc.w3(explicit).state is ItemState.FAILED
    assert cc.w3(_repo(tmp_path / "d", {"a.py": "x"})).state is ItemState.NOT_APPLICABLE


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_w3_fails_when_env_is_committed(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {".env": "A=1\n", "a.py": "x"})
    git = ["git", "-C", str(repo.root), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    r = cc.w3(repo)
    assert r.state is ItemState.FAILED and "committed" in r.reason


def test_i2_needs_a_lockfile_for_each_manifest_with_dependencies(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {
        "package.json": '{"workspaces": ["web"], "devDependencies": {"x": "1"}}', "pnpm-lock.yaml": "",
        "web/package.json": '{"dependencies": {"react": "^19"}}',  # locked by the workspace root
        "api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["fastapi"]\n',
        "tools/requirements.txt": "requests>=2\n",
        "empty/package.json": '{"name": "nothing"}',
    })  # fmt: skip
    r = cc.i2(repo)
    assert r.state is ItemState.FAILED and not r.blocks
    assert sorted(q.file for q in r.quotes) == ["api/pyproject.toml", "tools/requirements.txt"]
    ok = _repo(tmp_path / "ok", {"pyproject.toml": '[project]\ndependencies = ["x"]\n', "uv.lock": "", "requirements.txt": "x==1\n"})
    assert cc.i2(ok).state is ItemState.PASSED
    assert cc.i2(_repo(tmp_path / "none", {"a.py": "x"})).state is ItemState.NOT_APPLICABLE


def test_the_code_side_of_headers_cors_and_cookies(tmp_path: Path) -> None:
    risky = _repo(tmp_path / "a", {"server.js": (
        "app.use(cors({ origin: true, credentials: true }))\n"
        "app.use(session({ cookie: { httpOnly: false } }))\n"
    )})  # fmt: skip
    assert cc.w5_code(risky).state is ItemState.FAILED
    assert cc.w6_code(risky).state is ItemState.FAILED and cc.w6_code(risky).blocks
    assert cc.w7_code(risky).state is ItemState.FAILED
    safe = _repo(tmp_path / "b", {"main.py": (
        "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example'], allow_credentials=True)\n"
        "SESSION_COOKIE_SECURE = True\n"
    ), "server.js": "app.use(helmet())\n"})  # fmt: skip
    assert cc.w5_code(safe).state is ItemState.PASSED
    assert cc.w6_code(safe).state is ItemState.PASSED
    assert cc.w7_code(safe).state is ItemState.PASSED
    silent = _repo(tmp_path / "c", {"a.py": "print(1)"})
    assert cc.w7_code(silent).state is ItemState.NOT_CHECKED  # no flags in code: only the deployed URL can tell


def test_i7_blocks_on_keys_in_history_until_marked_rotated_and_always_on_keys_in_the_tree() -> None:
    hist = _leak("config.py", history=True)
    r = cc.i7(hist, True, [])
    assert r.state is ItemState.FAILED and r.blocks
    assert "https://platform.openai.com/api-keys" in r.observations[0]
    marked = cc.i7(hist, True, [RotationMark(fingerprint=hist[0].id, at="2026-11-20T10:00:00Z")])
    assert marked.state is ItemState.PASSED
    tree = _leak("config.py", history=False)
    still = cc.i7([*hist, *tree], True, [RotationMark(fingerprint=hist[0].id, at="2026-11-20T10:00:00Z")])
    assert still.state is ItemState.FAILED and "working tree" in still.reason
    assert cc.i7([], False, []).state is ItemState.NOT_CHECKED
    assert cc.i7([], True, []).state is ItemState.PASSED


def test_only_public_schema_tables_are_listed(tmp_path: Path) -> None:
    sql = "\n".join([
        "create table private.secrets (id int);",
        'create table "public"."notes" (id int);',
        "alter table private.secrets enable row level security;",
        "alter table public.notes enable row level security;",
    ])
    repo = _repo(tmp_path, {"supabase/migrations/001.sql": sql})
    assert [t["table"] for t in cc.supabase_tables(repo)] == ["notes"]
    assert cc.supabase_tables(repo)[0]["rls_enabled_in"] == "supabase/migrations/001.sql"


def test_w13_is_not_applicable_only_when_nothing_mentions_supabase(tmp_path: Path) -> None:
    plain = _repo(tmp_path / "plain", {"app.py": "print('hi')\n", "package.json": '{"dependencies": {"express": "4"}}'})
    r = cc.w13_not_applicable(plain)
    assert r is not None and r.state is ItemState.NOT_APPLICABLE and not r.blocks
    # a Supabase client in the code or manifest, or a supabase/ folder, leaves W13 to the agent and the live check
    assert cc.w13_not_applicable(_repo(tmp_path / "client", {"lib/db.ts": "import { createClient } from '@supabase/supabase-js'"})) is None
    assert cc.w13_not_applicable(_repo(tmp_path / "manifest", {"package.json": '{"dependencies": {"@supabase/supabase-js": "2"}}'})) is None
    assert cc.w13_not_applicable(_repo(tmp_path / "folder", {"supabase/migrations/001.sql": "select 1;"})) is None


def test_supabase_tables_and_where_rls_is_enabled(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {
        "supabase/migrations/001.sql": "create table public.profiles (id uuid);\nCREATE TABLE IF NOT EXISTS notes (id int);\n"
                                       "alter table public.profiles enable row level security;\n",
        "supabase/config.toml": "", "vercel.json": "{}", "other.sql": "create table ignored (x int);",
    })  # fmt: skip
    assert cc.supabase_tables(repo) == [
        {"table": "profiles", "created_in": "supabase/migrations/001.sql", "rls_enabled_in": "supabase/migrations/001.sql"},
        {"table": "notes", "created_in": "supabase/migrations/001.sql", "rls_enabled_in": None},
    ]
    assert cc.vercel_files(repo) == ["vercel.json"]
