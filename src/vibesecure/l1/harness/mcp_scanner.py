"""Tool descriptions checked by Cisco mcp-scanner, in static mode only (decided 2026-10-29, A).

A tool's description is text the model reads, so a description that tells the model to read a key
file or hide something from the user is an attack on every model given that tool. vibesecure
extracts the tools the repo defines (name, description, parameters) into the MCP `tools/list`
shape, and its prompts (prompt files and prompt text in the code, whole) into the `prompts/list`
shape with the text as the description, which is what the scanner reads, and hands both files to
`mcp-scanner static --analyzers yara`: offline, no key.

How it is run, and why:
- mcp-scanner 4.8.7 (Apache-2.0) lives in its own environment in our cache, installed once from a
  lock shipped with vibesecure (`mcp_scanner_lock.txt`, every package pinned with its sha256; uv
  refuses a mismatch). It is never imported: its dependencies (an older tree-sitter, LiteLLM, YARA)
  must not meet ours. A changed lock or a damaged environment is rebuilt or refused, never trusted.
- Only `static --tools <file> --analyzers yara` is ever run. Its other modes connect to or launch the
  MCP servers a config names, which would run the scanned repo's code; they are not reachable here.
- It runs from an empty folder of ours with a minimal environment (no keys), so nothing in the
  scanned repo or the user's shell can switch on its network analysers.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from vibesecure.schema.evidence import Evidence
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id
from vibesecure.schema.graph import Node, NodeType

VERSION = "4.8.7"
LOCK = "mcp_scanner_lock.txt"
PYTHON = "3.14"
TIMEOUT = 300
CHECK = "mcp-scanner.tool-description"
PROMPT_CHECK = "mcp-scanner.prompt-text"
NOTHING_TO_CHECK = "no tool descriptions or prompts to check"
MAX_PROMPT_CHARS = 8000
_SEVERITY = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
_KEEP_ENV = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA")


class ScannerUnavailable(RuntimeError):
    """mcp-scanner cannot run here; the reason is reported as "did not run", never as "no findings"."""


@dataclass
class McpScanResult:
    ran: bool = False
    not_run_reason: str = ""
    tools_scanned: int = 0
    prompts_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)


def _lock_text() -> str:
    return resources.files("vibesecure.l1.harness").joinpath(LOCK).read_text(encoding="utf-8")


def _exe(env: Path) -> Path:
    return env / ("Scripts" if os.name == "nt" else "bin") / ("mcp-scanner.exe" if os.name == "nt" else "mcp-scanner")


def ensure_mcp_scanner(cache_dir: Path, uv: str | None = None) -> Path:
    """The mcp-scanner executable in its own environment, installed from the hashed lock on first use."""
    if f"{sys.version_info.major}.{sys.version_info.minor}" != PYTHON:
        raise ScannerUnavailable(f"mcp-scanner {VERSION} is pinned for Python {PYTHON}, this is {sys.version_info.major}.{sys.version_info.minor}")
    lock = _lock_text()
    digest = hashlib.sha256(lock.encode()).hexdigest()
    env = cache_dir / "tools" / f"mcp-scanner-{VERSION}"
    marker = env / "vibesecure-lock.sha256"
    if marker.exists() and marker.read_text(encoding="utf-8").strip() == digest and _exe(env).exists():
        return _exe(env)
    uv = uv or shutil.which("uv")
    if uv is None:
        raise ScannerUnavailable("uv is not on PATH, so the pinned mcp-scanner environment cannot be built")
    if env.exists():
        shutil.rmtree(env)  # a different or half-built environment is never reused
    env.parent.mkdir(parents=True, exist_ok=True)
    lock_file = env.parent / f"mcp-scanner-{VERSION}.lock.txt"
    lock_file.write_text(lock, encoding="utf-8")
    steps = [
        [uv, "venv", "--quiet", "--python", sys.executable, str(env)],
        [uv, "pip", "install", "--quiet", "--python", str(env / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")),
         "--require-hashes", "--no-deps", "-r", str(lock_file)],
    ]  # fmt: skip
    for step in steps:
        done = subprocess.run(step, capture_output=True, text=True, timeout=900, check=False)
        if done.returncode != 0:
            shutil.rmtree(env, ignore_errors=True)
            raise ScannerUnavailable(f"building the mcp-scanner environment failed: {(done.stderr or done.stdout).strip()[-300:]}")
    marker.write_text(digest, encoding="utf-8")
    return _exe(env)


def tools_document(tools: list[Node]) -> dict[str, Any]:
    """The repo's tools in MCP `tools/list` shape: name, description, input schema."""
    out: list[dict[str, Any]] = []
    for t in sorted(tools, key=lambda n: n.id):
        params = t.attrs.get("parameters")
        props = {str(p["name"]): {"type": str(p.get("type") or "string")} for p in params if isinstance(p, dict) and p.get("name")} if isinstance(params, list) else {}
        out.append({"name": t.id, "description": str(t.attrs.get("description") or ""), "inputSchema": {"type": "object", "properties": props}})
    return {"tools": out}


def prompt_text(prompt: Node, root: Path | None) -> str:
    """The prompt as the repo wrote it: the stored excerpt is capped, so the span is read from the file."""
    text = str(prompt.attrs.get("excerpt") or "")
    span = prompt.evidence.span
    if root is not None and span is not None and span.start_byte is not None and span.end_byte is not None and span.end_byte > span.start_byte:
        try:
            text = (root / prompt.evidence.file).read_bytes()[span.start_byte : span.end_byte].decode("utf-8", errors="replace") or text
        except OSError:
            pass
    return text[:MAX_PROMPT_CHARS]


def prompts_document(prompts: list[Node], root: Path | None) -> dict[str, Any]:
    """The repo's prompts in MCP `prompts/list` shape, the whole text as the description."""
    return {"prompts": [{"name": p.id, "description": prompt_text(p, root), "arguments": []} for p in sorted(prompts, key=lambda n: n.id)]}


def command(exe: Path, tools_file: Path | None, prompts_file: Path | None = None) -> list[str]:
    """The only command vibesecure ever runs with mcp-scanner."""
    cmd = [str(exe), "--analyzers", "yara", "--format", "raw", "static"]
    if tools_file is not None:
        cmd += ["--tools", str(tools_file)]
    if prompts_file is not None:
        cmd += ["--prompts", str(prompts_file)]
    return cmd


def parse(stdout: str, tools: dict[str, Node], prompts: dict[str, Node] | None = None) -> list[Finding]:
    start = stdout.find("{")
    if start < 0:
        raise ValueError("mcp-scanner printed no JSON")
    data = json.loads(stdout[start:])
    findings: list[Finding] = []
    for r in data.get("scan_results", []):
        is_prompt = r.get("item_type") == "prompt"
        tool = (prompts or {}).get(str(r.get("prompt_name"))) if is_prompt else tools.get(str(r.get("tool_name")))
        yara = (r.get("findings") or {}).get("yara_analyzer") or {}
        severity = _SEVERITY.get(str(yara.get("severity", "")).upper())
        if tool is None or r.get("is_safe") or severity is None:
            continue
        threats = [str(t).lower() for t in yara.get("threat_names", [])][:6]
        ev = tool.evidence
        check = PROMPT_CHECK if is_prompt else CHECK
        what = f"the prompt {tool.name[:60]}" if is_prompt else f"the description of tool {tool.name}"
        findings.append(Finding(
            id=stable_finding_id(check, ev.file, [tool.id]), check_id=check, layer=Layer.L1, severity=severity, confidence=0.5 if is_prompt else 0.7,
            title="A prompt carries instructions that steer the model against the user" if is_prompt else "A tool description carries instructions aimed at the model",
            message=f"{what} matches mcp-scanner rules for {', '.join(threats) or 'a threat'}: a model reads it as instructions",
            source_tool="mcp-scanner", evidence=Evidence(file=ev.file, start_line=ev.start_line, end_line=ev.end_line, span=ev.span, extraction_method="mcp-scanner static (yara)"),
            node_ids=[tool.id], fix_type=FixType.GUIDANCE, needs_verification=True, category="ai",
            attrs={"threats": [*threats], "scanner_version": VERSION, "taxonomies": [*[str(t.get("aisubtech_name")) for t in yara.get("mcp_taxonomies", []) if isinstance(t, dict)][:6]]},
        ))  # fmt: skip
    return findings


def scan_tool_descriptions(nodes: list[Node], work_dir: Path, ensure: Any, root: Path | None = None) -> McpScanResult:
    """`ensure`: a callable giving the executable (it may download the pinned environment), or None when switched off.
    `root`: the repo, read for the full text of its prompts."""
    res = McpScanResult()
    tools = {n.id: n for n in nodes if n.type == NodeType.TOOL and str(n.attrs.get("description") or "").strip()}
    prompts = {n.id: n for n in nodes if n.type == NodeType.PROMPT and str(n.attrs.get("excerpt") or "").strip()}
    if not tools and not prompts:
        res.not_run_reason = NOTHING_TO_CHECK
        return res
    if ensure is None:
        res.not_run_reason = "mcp-scanner is switched off"
        return res
    try:
        exe = ensure()
    except (ScannerUnavailable, OSError, subprocess.SubprocessError) as exc:
        res.not_run_reason = str(exc)[:300]
        return res
    folder = work_dir / "mcp-scanner"
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    tools_file = folder / "tools.json" if tools else None
    prompts_file = folder / "prompts.json" if prompts else None
    if tools_file is not None:
        tools_file.write_text(json.dumps(tools_document(list(tools.values()))), encoding="utf-8")
    if prompts_file is not None:
        prompts_file.write_text(json.dumps(prompts_document(list(prompts.values()), root)), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k.upper() in _KEEP_ENV}  # no keys reach it
    try:
        done = subprocess.run(command(Path(exe), tools_file, prompts_file), cwd=folder, env=env, capture_output=True, text=True, timeout=TIMEOUT, check=False)
        res.findings = parse(done.stdout, tools, prompts)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        res.not_run_reason = f"mcp-scanner failed: {str(exc)[:200]}"
        return res
    res.ran, res.tools_scanned, res.prompts_scanned = True, len(tools), len(prompts)
    return res
