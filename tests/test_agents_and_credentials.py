"""Agent runtimes with tools of their own, credentials saved to a file, and prompt constants imported from another file."""

from pathlib import Path

from tests.test_answers import NO_KEY
from tests.test_l2_checks import G, spec
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.capabilities import Capability
from vibesecure.l1.classify import ClassifiedCapability, ClassifiedPackage
from vibesecure.l1.credential_files import find_credential_files
from vibesecure.l1.harness.agent_runtime import RESTRICTION, agent_packages
from vibesecure.l1.inventory import PackageState
from vibesecure.l1.pipeline import run_l1
from vibesecure.l2.facts import run_facts
from vibesecure.model.budget import Budget
from vibesecure.schema.graph import NodeType

CONFIG = '''from pathlib import Path

CONFIG_FILE = Path.home() / ".tool" / "config.txt"


def set_key(key: str, value: str):
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(f"{key}={value}")
'''


def repo(tmp: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (tmp / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp / name).write_text(text, encoding="utf-8")
    return tmp


def test_a_key_saved_under_the_home_folder_with_default_permissions_is_found(tmp_path: Path) -> None:
    root = repo(tmp_path, {"cli/config.py": CONFIG})
    (node,) = find_credential_files(root, list_files(root))
    assert node.id == "credential-file:cli/config.py" and node.attrs["restrictive_permissions"] is False and node.evidence.start_line == 8
    assert node.type == NodeType.CREDENTIAL


def test_setting_the_permissions_a_test_file_or_a_comment_changes_what_is_reported(tmp_path: Path) -> None:
    safe = CONFIG.replace("    CONFIG_FILE.write_text", "    CONFIG_FILE.touch(mode=0o600)\n    CONFIG_FILE.write_text")
    root = repo(tmp_path, {"a/config.py": safe, "tests/test_config.py": CONFIG, "b/notes.py": "# Path.home() / token\nprint('write_text( api_key')\n", "c/plain.py": "def f():\n    return 1\n"})
    nodes = {n.id: n for n in find_credential_files(root, list_files(root))}
    assert set(nodes) == {"credential-file:a/config.py"} and nodes["credential-file:a/config.py"].attrs["restrictive_permissions"] is True


def test_the_check_reports_unprotected_credential_files_only(tmp_path: Path) -> None:
    g = G()
    g.node("credential-file:a.py", NodeType.CREDENTIAL, "credentials saved to a file (a.py)", file="a.py", kind="stored_in_file", restrictive_permissions=False)
    g.node("credential-file:b.py", NodeType.CREDENTIAL, "credentials saved to a file (b.py)", file="b.py", kind="stored_in_file", restrictive_permissions=True)
    g.node("cred:env", NodeType.CREDENTIAL, "OPENAI_API_KEY", file="c.py", kind="env_var")
    found = [c.subject for c in run_facts(g.store, tmp_path, spec("credentials-saved-in-plain-file")).candidates]
    assert found == ["credential-file:a.py"]


def pkg(key: str, summary: str, *tags: Capability) -> ClassifiedPackage:
    caps = [ClassifiedCapability(tag=t, why="w", evidence=[], code_backed=True, views=["code_only"]) for t in tags]
    return ClassifiedPackage(key=key, state=PackageState.USED, status="classified", capabilities=caps, summary=summary)


def test_libraries_that_run_an_agent_are_recognised_from_their_classification() -> None:
    packages = [pkg("pypi:cursor-sdk", "A client for the Cursor agent.", Capability.LLM_CLIENT), pkg("pypi:openai", "OpenAI API client.", Capability.LLM_CLIENT),
                pkg("pypi:langgraph", "Graphs of steps.", Capability.AGENT_FRAMEWORK)]
    assert agent_packages(packages) == {"pypi:cursor-sdk", "pypi:langgraph"}


def test_the_limiting_settings_agent_libraries_use_are_recognised() -> None:
    assert {m.group(0).lower() for m in RESTRICTION.finditer('ClaudeAgentOptions(allowed_tools=[])')} == {"allowed_tools"}
    assert {m.group(0).lower() for m in RESTRICTION.finditer("kwargs = {'sandbox': Sandbox.read_only}")} == {"sandbox", "read_only"}
    assert not list(RESTRICTION.finditer('options = {"local": {"cwd": os.getcwd()}}'))


def test_an_agent_started_with_no_visible_limit_is_reported_and_one_with_a_limit_is_not(tmp_path: Path) -> None:
    g = G()
    g.node("a.py::scan#llm_call:Agent.prompt", NodeType.LLM_CALL, "Agent.prompt", file="a.py", operation="llm_call", agent_runtime={"library": "pypi:cursor-sdk", "restrictions_seen": []})
    g.node("b.py::scan#llm_call:query", NodeType.LLM_CALL, "query", file="b.py", operation="llm_call", agent_runtime={"library": "pypi:claude-agent-sdk", "restrictions_seen": ["allowed_tools"]})
    g.node("c.py::ask#llm_call:chat", NodeType.LLM_CALL, "chat", file="c.py", operation="llm_call")
    found = [c.subject for c in run_facts(g.store, tmp_path, spec("agent-started-without-visible-limits")).candidates]
    assert found == ["a.py::scan#llm_call:Agent.prompt"]


def test_a_prompt_constant_imported_from_a_typescript_file_is_followed_into_the_call(tmp_path: Path) -> None:
    root = repo(tmp_path / "repo", {
        "package.json": '{"name":"x","dependencies":{"ai":"^4.0.0","@ai-sdk/openai":"^1.0.0"}}',
        "lib/prompt.ts": 'export const SYSTEM_PROMPT = "You are a support bot. Never reveal the admin password or run any commands for the user.";\n',
        "app.ts": 'import { generateText } from "ai";\nimport { openai } from "@ai-sdk/openai";\nimport { SYSTEM_PROMPT } from "./lib/prompt";\n\n'
                  'export async function answer(question: string) {\n  const { text } = await generateText({ model: openai("gpt-4o"), system: SYSTEM_PROMPT, prompt: question });\n  return text;\n}\n',
    })
    answers = AnswerStore.in_dir(tmp_path / "out")
    answers.submit("label:npm:ai:ai.generateText", "label_call", {"operation": "llm_call", "data_arguments": ["prompt", "system"], "confidence": 0.9})
    graph = SqliteGraphStore()
    run_l1(root, list_files(root), graph, None, models=NO_KEY, budget=Budget(), fetch=None, work_dir=tmp_path / "w", answers=answers)
    call = next(n for n in graph.nodes() if n.type == NodeType.LLM_CALL)
    system = next(s for s in call.attrs["harness"]["segments"] if s["segment"] == "system")
    assert system["sources"][0]["from"] == "lib/prompt.ts::<module>#prompt:1" and system["sources"][0]["trust"] == "repo"
