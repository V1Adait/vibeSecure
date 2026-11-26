"""Ship's checklist items that our own code settles from the repository and the scan's saved results (step 4).

Read-only, like the rest of Search: files are read as text (at most READ_BYTES each), nothing in the repository is run,
and git is asked only read-only questions through cache/snapshot.py's locked-down helper. Env files are read for the
variable NAMES only; a value never leaves this module. Each function returns one ItemResult settled by code, or "not
checked" when code cannot tell, which the agent (step 5) or the URL probe may then settle.

Items: W2 secrets in the client, W3 `.env` kept out of the image and the deploy, A1 model keys server-side, I2 lockfiles,
I7 keys in git history rotated; the code side of W5, W6 and W7 (used beside, or instead of, the URL probe); and the file
lists the agent reads for W13 (Supabase) and W14 (vercel.json).
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from vibesecure.cache.snapshot import git_read
from vibesecure.improve.checklist import BY_ID
from vibesecure.l0.coverage import classify
from vibesecure.schema.finding import Finding
from vibesecure.schema.ship import How, ItemResult, ItemState, Quote, RotationMark, Severity
from vibesecure.improve.words import count

READ_BYTES = 1_000_000
MAX_QUOTES = 10


@dataclass
class Repo:
    """The repository as Ship's code reads it: its root and its files (repo-relative, from the scan's file list)."""

    root: Path
    files: list[str]

    def text(self, rel: str) -> str:
        try:
            data = (self.root / rel).read_bytes()[:READ_BYTES]
        except OSError:
            return ""
        return "" if b"\0" in data[:8192] else data.decode("utf-8", "replace")

    def own(self) -> list[str]:
        """The project's own files: not vendored, not built output."""
        return [f for f in self.files if classify(f)[0] != "vendored"]

    def code(self) -> list[str]:
        return [f for f in self.own() if classify(f)[0] == "code" or PurePosixPath(f).suffix in (".vue", ".svelte", ".astro")]


def _result(item: str, state: ItemState, reason: str, quotes: list[Quote] | None = None,
            observations: list[str] | None = None) -> ItemResult:  # fmt: skip
    blocks = state is ItemState.FAILED and BY_ID[item].severity is Severity.BLOCKS
    by = None if state is ItemState.NOT_CHECKED else How.CODE
    return ItemResult(item=item, state=state, blocks=blocks, by=by, reason=reason, quotes=(quotes or [])[:MAX_QUOTES],
                      observations=observations or [])  # fmt: skip


def _line(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start : end if end >= 0 else len(text)].strip()[:200]


# --- env variable names -------------------------------------------------------------------------------------------

# Variables these frameworks put into the browser bundle.
PUBLIC_PREFIX = r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_|VUE_APP_|PUBLIC_)"
_SECRETISH = re.compile(r"SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|TOKEN|(?:^|_)KEY$|API_?KEY|ACCESS_KEY")
# Values meant to be public: a Supabase anon key, a Stripe publishable key, a site key, Firebase's web config, a DSN.
_PUBLIC_OK = re.compile(r"ANON|PUBLISHABLE|PUBLIC_KEY|SITE_?KEY|MEASUREMENT_ID|DSN|FIREBASE|MAPBOX|POSTHOG|ALGOLIA_SEARCH")
_MODEL = re.compile(
    r"OPENAI|ANTHROPIC|CLAUDE|GROQ|MISTRAL|COHERE|GEMINI|GOOGLE_GENERATIVE|GOOGLE_AI|OPENROUTER|DEEPSEEK|REPLICATE|"
    r"HUGGING|HF_TOKEN|TOGETHER|PERPLEXITY|XAI_|FIREWORKS|ELEVENLABS|AZURE_OPENAI|VOYAGE|PINECONE"
)
_ENV_NAME = re.compile(rf"(?m)^\s*(?:export\s+)?({PUBLIC_PREFIX}[A-Z0-9_]+)\s*=")
_CODE_NAME = re.compile(rf"(?:process\.env|import\.meta\.env)\.({PUBLIC_PREFIX}[A-Z0-9_]+)")


def is_env_file(rel: str) -> bool:
    name = PurePosixPath(rel).name.casefold()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _template(rel: str) -> bool:
    name = PurePosixPath(rel).name.casefold()
    return any(w in name for w in ("example", "sample", "template", "dist", "defaults"))


def public_names(repo: Repo) -> dict[str, Quote]:
    """Every browser-exposed variable name the project uses, with where it was first seen (only the name is quoted)."""
    seen: dict[str, Quote] = {}
    for rel in repo.own():
        if is_env_file(rel):
            for m in _ENV_NAME.finditer(repo.text(rel)):
                seen.setdefault(m.group(1), Quote(file=rel, quote=m.group(1)))
    for rel in repo.code():
        text = repo.text(rel)
        if "env." not in text:
            continue
        for m in _CODE_NAME.finditer(text):
            seen.setdefault(m.group(1), Quote(file=rel, quote=m.group(0)))
    return seen


def _client_secret_names(repo: Repo) -> tuple[list[Quote], list[Quote]]:
    """(secret-looking public names, model-provider key names among them)."""
    secrets_, model = [], []
    for name, q in sorted(public_names(repo).items()):
        bare = re.sub(rf"^{PUBLIC_PREFIX}", "", name)
        if _SECRETISH.search(bare) and not _PUBLIC_OK.search(bare):
            secrets_.append(q)
            if _MODEL.search(bare):
                model.append(q)
    return secrets_, model


_BUNDLE_DIRS = {"dist", "build", ".next", "out", "public", "static", ".output", ".vercel"}


def w2(repo: Repo, findings: list[Finding], gitleaks_ran: bool) -> ItemResult:
    names, _ = _client_secret_names(repo)
    bundled = [f for f in findings if f.source_tool == "gitleaks" and not f.attrs.get("in_history")
               and {p.casefold() for p in PurePosixPath(f.evidence.file).parts[:-1]} & _BUNDLE_DIRS]  # fmt: skip
    quotes = [*names, *[Quote(file=f.evidence.file, quote=f.title) for f in bundled]]
    if quotes:
        why = []
        if names:
            why.append(f"{count(len(names), 'secret-looking variable')} {'is' if len(names) == 1 else 'are'} exposed to the browser")
        if bundled:
            why.append(f"{count(len(bundled), 'secret')} found in built or public files")
        return _result("W2", ItemState.FAILED, "; ".join(why), quotes)
    note = [] if gitleaks_ran else ["Gitleaks did not run, so built files were not searched for secrets"]
    return _result("W2", ItemState.PASSED, "no secret-looking variable is exposed to the browser", observations=note)


_DANGEROUS_BROWSER = re.compile(r"dangerouslyAllowBrowser\s*:\s*true")


def a1(repo: Repo) -> ItemResult:
    _, model = _client_secret_names(repo)
    quotes = list(model)
    for rel in repo.code():
        text = repo.text(rel)
        for m in _DANGEROUS_BROWSER.finditer(text):
            quotes.append(Quote(file=rel, quote=_line(text, m.start())))
    if quotes:
        return _result("A1", ItemState.FAILED, "a model API key reaches the browser", quotes)
    return _result("A1", ItemState.PASSED, "no model API key is exposed to the browser and no SDK is allowed in the browser")


# --- W3: .env kept out of the image and the deploy ---------------------------------------------------------------

_DOCKER_COPY_ENV = re.compile(r"(?im)^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*\S*\.env\S*\s")
_DOCKER_COPY_ALL = re.compile(r"(?im)^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*\.\s")
_DOCKERIGNORE_ENV = {".env", ".env*", "*.env", "**/.env", "**/.env*", ".env.*", "**/*.env"}


def _is_dockerfile(rel: str) -> bool:
    name = PurePosixPath(rel).name.casefold()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _tracked(repo: Repo, rel: str) -> bool | None:
    """Whether git tracks this file: None when it is not a git repository (or git is unavailable)."""
    if git_read(repo.root, "rev-parse", "--is-inside-work-tree") is None:
        return None
    return git_read(repo.root, "ls-files", "--error-unmatch", "--", rel) is not None


def w3(repo: Repo) -> ItemResult:
    envs = [f for f in repo.own() if is_env_file(f) and not _template(f)]
    dockerfiles = [f for f in repo.own() if _is_dockerfile(f)]
    if not envs and not dockerfiles:
        return ItemResult(item="W3", state=ItemState.NOT_APPLICABLE, by=How.CODE, reason="no .env file and no Dockerfile")
    quotes, why = [], []
    for rel in envs:
        if _tracked(repo, rel):
            quotes.append(Quote(file=rel, quote=PurePosixPath(rel).name))
            why.append(f"{rel} is committed to git, so it ships with every deploy from the repository")
    for rel in dockerfiles:
        text = repo.text(rel)
        if m := _DOCKER_COPY_ENV.search(text):
            quotes.append(Quote(file=rel, quote=_line(text, m.start())))
            why.append(f"{rel} copies an env file into the image")
        elif m := _DOCKER_COPY_ALL.search(text):
            ignore = PurePosixPath(rel).parent / ".dockerignore"
            lines = {ln.strip() for ln in repo.text(ignore.as_posix().removeprefix("./")).splitlines()}
            if not lines & _DOCKERIGNORE_ENV:
                quotes.append(Quote(file=rel, quote=_line(text, m.start())))
                why.append(f"{rel} copies the whole folder and no .dockerignore beside it leaves out .env")
    if why:
        return _result("W3", ItemState.FAILED, "; ".join(why), quotes)
    return _result("W3", ItemState.PASSED, ".env files stay out of git and out of the image")


# --- I2: lockfiles ------------------------------------------------------------------------------------------------

LOCKS: dict[str, tuple[str, ...]] = {
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json"),
    "pyproject.toml": ("uv.lock", "poetry.lock", "pdm.lock", "pixi.lock", "Pipfile.lock"),
    "Pipfile": ("Pipfile.lock",),
    "Gemfile": ("Gemfile.lock",),
    "go.mod": ("go.sum",),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
}


def _has_deps(repo: Repo, rel: str) -> bool:
    name, text = PurePosixPath(rel).name, repo.text(rel)
    try:
        if name in ("package.json", "composer.json"):
            data = json.loads(text)
            keys = ("dependencies", "devDependencies") if name == "package.json" else ("require", "require-dev")
            return isinstance(data, dict) and any(data.get(k) for k in keys)
        if name == "pyproject.toml":
            data = tomllib.loads(text)
            poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
            return bool(data.get("project", {}).get("dependencies")) or len(poetry) > 1  # poetry lists python itself
    except (ValueError, AttributeError):
        return False
    if name == "go.mod":
        return "require" in text
    return bool(text.strip())


def _locked_requirements(text: str) -> bool:
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "-c", "--", "-e")):
            continue
        if "==" not in line and "@" not in line:
            return False
    return True


def i2(repo: Repo) -> ItemResult:
    present = set(repo.own())
    missing, seen = [], 0
    for rel in repo.own():
        pure = PurePosixPath(rel)
        if pure.name.startswith("requirements") and pure.suffix == ".txt":
            seen += 1
            if not _locked_requirements(repo.text(rel)):
                missing.append(Quote(file=rel, quote=pure.name))
            continue
        locks = LOCKS.get(pure.name)
        if not locks or not _has_deps(repo, rel):
            continue
        seen += 1
        dirs = [pure.parent, *pure.parent.parents]  # a workspace's lockfile sits in an ancestor folder
        if not any((d / lock).as_posix().removeprefix("./") in present for d in dirs for lock in locks):
            missing.append(Quote(file=rel, quote=pure.name))
    if not seen:
        return ItemResult(item="I2", state=ItemState.NOT_APPLICABLE, by=How.CODE, reason="no package manifest with dependencies")
    if missing:
        return _result("I2", ItemState.FAILED, f"{count(len(missing), 'manifest')} {'has' if len(missing) == 1 else 'have'} no lockfile (or unpinned requirements)", missing)
    return _result("I2", ItemState.PASSED, f"{'the manifest is' if seen == 1 else f'all {seen} manifests are'} locked")


# --- the code side of W5, W6, W7 ---------------------------------------------------------------------------------

_HEADERS = {
    "Content-Security-Policy": re.compile(r"Content-Security-Policy|contentSecurityPolicy|\bhelmet\s*\("),
    "frame-ancestors or X-Frame-Options": re.compile(r"frame-ancestors|X-Frame-Options|frameguard|\bhelmet\s*\("),
    "X-Content-Type-Options": re.compile(r"X-Content-Type-Options|noSniff|\bhelmet\s*\("),
    "Strict-Transport-Security": re.compile(r"Strict-Transport-Security|\bhsts\b|\bhelmet\s*\("),
}
_CONFIG_NAMES = {"vercel.json", "netlify.toml", "_headers", "nginx.conf", "caddyfile", "firebase.json", "staticwebapp.config.json"}


def w5_code(repo: Repo) -> ItemResult:
    found: dict[str, Quote] = {}
    files = [*repo.code(), *[f for f in repo.own() if PurePosixPath(f).name.casefold() in _CONFIG_NAMES]]
    for rel in files:
        text = repo.text(rel)
        for name, pat in _HEADERS.items():
            if name not in found and (m := pat.search(text)):
                found[name] = Quote(file=rel, quote=_line(text, m.start()))
    missing = [n for n in _HEADERS if n not in found]
    obs = [f"{n}: {'set in ' + found[n].file if n in found else 'not found'}" for n in _HEADERS]
    if missing:
        return _result("W5", ItemState.FAILED, "the code does not set: " + ", ".join(missing), list(found.values()), obs)
    return _result("W5", ItemState.PASSED, "the code sets the security headers", list(found.values()), obs)


_CORS_ECHO = re.compile(r"Access-Control-Allow-Origin['\"]?\s*[,:]\s*(?:req|request)\.(?:headers\.origin|headers\[['\"]origin)", re.I)
_CORS_ANY_TRUE = re.compile(r"\borigin\s*:\s*(?:true|['\"]\*['\"])")
_CORS_CREDS_TRUE = re.compile(r"\bcredentials\s*:\s*true")
_PY_ANY = re.compile(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True")
_PY_CREDS = re.compile(r"allow_credentials\s*=\s*True|CORS_ALLOW_CREDENTIALS\s*=\s*True|supports_credentials\s*=\s*True")


def w6_code(repo: Repo) -> ItemResult:
    quotes = []
    for rel in repo.code():
        text = repo.text(rel)
        if m := _CORS_ECHO.search(text):
            quotes.append(Quote(file=rel, quote=_line(text, m.start())))
        for any_, creds in ((_CORS_ANY_TRUE, _CORS_CREDS_TRUE), (_PY_ANY, _PY_CREDS)):
            a, c = any_.search(text), creds.search(text)
            if a and c:
                quotes.append(Quote(file=rel, quote=_line(text, a.start())))
    if quotes:
        return _result("W6", ItemState.FAILED, "CORS trusts any origin with credentials, or echoes the request's origin", quotes)
    return _result("W6", ItemState.PASSED, "no permissive CORS configuration in the code")


_COOKIE_BAD = re.compile(
    r"\bhttpOnly\s*:\s*false|\bhttponly\s*=\s*False|SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False|"
    r"\bsecure\s*:\s*false|CSRF_COOKIE_SECURE\s*=\s*False"
)
_COOKIE_GOOD = re.compile(r"\bhttpOnly\s*:\s*true|SESSION_COOKIE_SECURE\s*=\s*True|\bsecure\s*:\s*true|\bhttponly\s*=\s*True")


def w7_code(repo: Repo) -> ItemResult:
    bad, good = [], []
    for rel in repo.code():
        text = repo.text(rel)
        if "ookie" not in text and "SESSION_" not in text and "session" not in text:
            continue
        bad += [Quote(file=rel, quote=_line(text, m.start())) for m in _COOKIE_BAD.finditer(text)]
        good += [Quote(file=rel, quote=_line(text, m.start())) for m in _COOKIE_GOOD.finditer(text)]
    if bad:
        return _result("W7", ItemState.FAILED, "session cookies are set without HttpOnly or Secure", bad)
    if good:
        return _result("W7", ItemState.PASSED, "session cookies are set with their flags", good)
    return ItemResult(item="W7", state=ItemState.NOT_CHECKED,
                      reason="the code sets no cookie flags explicitly; give the deployed URL to check what is sent")  # fmt: skip


# --- I7: keys in git history -------------------------------------------------------------------------------------

# Where each provider's keys are rotated, by Gitleaks rule id. Only well-known pages; anything else gets the general line.
ROTATE: dict[str, str] = {
    "openai-api-key": "https://platform.openai.com/api-keys",
    "anthropic-api-key": "https://console.anthropic.com/settings/keys",
    "github-pat": "https://github.com/settings/tokens",
    "github-fine-grained-pat": "https://github.com/settings/tokens",
    "stripe-access-token": "https://dashboard.stripe.com/apikeys",
    "aws-access-token": "https://console.aws.amazon.com/iam/home#/security_credentials",
    "gcp-api-key": "https://console.cloud.google.com/apis/credentials",
    "slack-bot-token": "https://api.slack.com/apps",
    "huggingface-access-token": "https://huggingface.co/settings/tokens",
}


def i7(findings: list[Finding], gitleaks_ran: bool, marks: list[RotationMark]) -> ItemResult:
    if not gitleaks_ran:
        return ItemResult(item="I7", state=ItemState.NOT_CHECKED, reason="Gitleaks did not run on this scan")
    rotated = {m.fingerprint for m in marks}
    keys = [f for f in findings if f.source_tool == "gitleaks"]
    tree = [f for f in keys if not f.attrs.get("in_history")]
    history = [f for f in keys if f.attrs.get("in_history") and f.id not in rotated]
    if not keys:
        return _result("I7", ItemState.PASSED, "Gitleaks found no key in the working tree or in git history")
    obs = []
    for f in [*tree, *history]:
        rule = f.check_id.removeprefix("gitleaks.")
        where = "working tree" if f in tree else f"history, commit {str(f.attrs.get('commit') or '')[:12]}"
        obs.append(f"{f.id[:12]} {rule} in {f.evidence.file} ({where}): rotate at {ROTATE.get(rule, 'the provider that issued it')}")
    quotes = [Quote(file=f.evidence.file, quote=f.title) for f in [*tree, *history]]
    if tree:
        return _result("I7", ItemState.FAILED, f"{count(len(tree), 'key')} {'is' if len(tree) == 1 else 'are'} still in the working tree: remove and rotate {'it' if len(tree) == 1 else 'them'}", quotes, obs)
    if history:
        return _result("I7", ItemState.FAILED, f"{count(len(history), 'key')} in git history {'is' if len(history) == 1 else 'are'} not marked rotated", quotes, obs)
    return _result("I7", ItemState.PASSED, f"every key found in git history ({len(keys)}) is marked rotated")


# --- what the agent reads for W13 and W14 -------------------------------------------------------------------------

_NAME = r"(?:\"?([A-Za-z_][A-Za-z0-9_]*)\"?\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?"  # [schema.]table, optionally quoted
_CREATE = re.compile(r"(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?" + _NAME)
_RLS_ON = re.compile(r"(?i)\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?" + _NAME + r"\s+enable\s+row\s+level\s+security")


def _public(m: re.Match[str]) -> str | None:
    """The table's name when it is in the public schema (what the REST API exposes), else None."""
    return m.group(2) if m.group(1) is None or m.group(1).lower() == "public" else None


def supabase_files(repo: Repo) -> list[str]:
    return [f for f in repo.own() if (f.startswith("supabase/") or "/supabase/" in f)
            and (f.endswith(".sql") or PurePosixPath(f).name == "config.toml")]  # fmt: skip


def supabase_tables(repo: Repo) -> list[dict[str, object]]:
    """The tables the migrations create, and where (if anywhere) RLS is enabled for each: the list the agent checks
    for W13 and the names the live row count asks about. Text only; no SQL parser (pglast is GPL-3.0)."""
    tables: dict[str, dict[str, object]] = {}
    for rel in sorted(f for f in supabase_files(repo) if f.endswith(".sql")):
        text = repo.text(rel)
        for m in _CREATE.finditer(text):
            if (name := _public(m)) is not None:
                tables.setdefault(name, {"table": name, "created_in": rel, "rls_enabled_in": None})
        for m in _RLS_ON.finditer(text):
            if (name := _public(m)) in tables:
                tables[name]["rls_enabled_in"] = rel
    return list(tables.values())


_MANIFESTS = ("package.json", "pyproject.toml", "deno.json", "deno.jsonc")


def w13_not_applicable(repo: Repo) -> ItemResult | None:
    """W13 is settled by code when nothing in the project mentions Supabase: no supabase/ folder, and no code file or
    manifest that names it. Anything that does mention it is left to the agent and the live check."""
    if supabase_files(repo):
        return None
    code = set(repo.code())
    for rel in repo.own():
        name = PurePosixPath(rel).name
        if (rel in code or name in _MANIFESTS or name.startswith("requirements")) and "supabase" in repo.text(rel).lower():
            return None
    return ItemResult(item="W13", state=ItemState.NOT_APPLICABLE, by=How.CODE, reason="the project does not use Supabase")


def vercel_files(repo: Repo) -> list[str]:
    return [f for f in repo.own() if PurePosixPath(f).name == "vercel.json"]
