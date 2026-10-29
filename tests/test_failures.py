"""The failure grid: what a function does when a labelled call raises, and the fail-open check (no model)."""

from pathlib import Path

import pytest

from tests.test_controlflow import cfg_of, span
from tests.test_defences import APP, Built
from tests.test_l2_checks import G, spec as check_spec
from tests.test_tools import graph
from vibesecure.l1.harness.failures import failure_grid
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.resolve.controlflow import on_failure
from vibesecure.l2.facts import run_facts
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import NodeType


def status(src: str, call: str, path: str = "a.py") -> dict[str, object]:
    return on_failure(cfg_of(src, path), span(src, call))


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ("def f(t):\n    verify(t)\n    delete()\n", "propagates"),
        ("def f(t):\n    try:\n        verify(t)\n    except Exception:\n        raise\n    delete()\n", "propagates"),
        ("def f(t):\n    try:\n        verify(t)\n    except Exception:\n        return None\n    delete()\n", "caught_and_stops"),
        ("def f(t):\n    try:\n        verify(t)\n    except Exception:\n        raise PermissionError()\n    delete()\n", "propagates"),
        ("def f(t):\n    try:\n        verify(t)\n    except Exception:\n        pass\n    delete()\n", "caught_and_continues"),
        ("def f(t):\n    try:\n        verify(t)\n    except Exception:\n        log('bad')\n    delete()\n", "caught_and_continues"),
        ("def f(t):\n    try:\n        verify(t)\n        delete()\n    except Exception:\n        log('bad')\n", "caught_and_stops"),
        ("def f(ts):\n    for t in ts:\n        try:\n            verify(t)\n        except Exception:\n            continue\n        delete(t)\n", "caught_and_stops"),
    ],
)
def test_what_happens_when_the_call_raises(src: str, expected: str) -> None:
    assert status(src, "verify(t)")["status"] == expected


def test_a_handler_that_returns_true_is_caught_and_stops_and_says_what_it_returns() -> None:
    got = status("def ok(t):\n    try:\n        verify(t)\n    except Exception:\n        return True\n    return True\n", "verify(t)")
    assert got == {"status": "caught_and_stops", "typed": False, "handler_returns": ["true"]}  # a check function that says yes on error: the role's failure facts show it


def test_a_typed_handler_is_marked() -> None:
    got = status("def f(t):\n    try:\n        verify(t)\n    except ValueError:\n        pass\n    delete()\n", "verify(t)")
    assert got["status"] == "caught_and_continues" and got["typed"] is True


def test_javascript_catch_that_swallows() -> None:
    src = "async function f(t) {\n  try {\n    await verify(t);\n  } catch (e) {\n    console.log(e);\n  }\n  await remove();\n}\n"
    assert status(src, "verify(t)", "a.ts")["status"] == "caught_and_continues"
    stops = "async function f(t) {\n  try {\n    await verify(t);\n  } catch (e) {\n    return res.status(401).end();\n  }\n  await remove();\n}\n"
    assert status(stops, "verify(t)", "a.ts")["status"] == "caught_and_stops"


def test_a_call_not_in_the_function_is_unlocated() -> None:
    assert status("def f():\n    a()\n\ndef g():\n    verify(t)\n", "verify(t)")["status"] == "unlocated"


# ------------------------------------------------------------------------------------- the grid


def test_the_grid_reads_every_labelled_call_in_its_own_function(tmp_path: Path) -> None:
    b = Built(graph(tmp_path, {"app.py": APP}))
    valid = b.add("lenient", "validate", "is_valid(x)", failure="returns_false")
    chat = b.add("lenient", "llm_call", "client.chat(x)")
    grid = failure_grid(b.cg, OperationGraph(nodes=b.nodes, edges=b.edges))
    assert grid[valid]["on_failure"]["status"] == "propagates" and grid[chat]["on_failure"]["status"] == "propagates"


# ----------------------------------------------------------------------------------- the check


def op(status_: str, operation: str = "auth_check", typed: bool = False) -> G:
    return G().node("f#auth_check:verify", NodeType.OPERATION, "verify", operation=operation, on_failure={"status": status_, "typed": typed})


def test_a_check_that_fails_open_is_a_finding() -> None:
    (c,) = run_facts(op("caught_and_continues").store, Path("."), check_spec("check-fails-open")).candidates
    assert c.severity == Severity.HIGH and "treated like a passed one" in c.detail and "auth_check call verify" in c.detail


@pytest.mark.parametrize(("status_", "operation"), [("caught_and_stops", "auth_check"), ("propagates", "validate"), ("caught_and_continues", "log"), ("caught_and_continues", "llm_call")])
def test_a_check_that_stops_or_a_call_that_is_not_a_check_is_not(status_: str, operation: str) -> None:
    assert run_facts(op(status_, operation).store, Path("."), check_spec("check-fails-open")).candidates == []


def test_end_to_end_a_swallowed_identity_check_is_found(tmp_path: Path) -> None:
    import shutil

    from tests.test_l2_engine import FIXTURES, scan_and_check
    from tests.test_pass_through import decide

    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "auth-order", root)
    api = root / "app" / "api.py"
    api.write_text(api.read_text(encoding="utf-8") + (
        '\n\n@router.post("/swallowed")\nasync def swallowed(request, db: Db):\n    try:\n        await authenticate(request)\n'
        '    except Exception:\n        print("auth failed")\n    await save_note(db, "s")\n'
    ), encoding="utf-8")
    _, result, store = scan_and_check(root, tmp_path / "w", decide)
    (f,) = [f for f in result.findings if f.check_id == "check-fails-open"]
    assert f.node_ids[0] == "app/api.py::swallowed#auth_check:authenticate" and f.severity == Severity.HIGH
    safe = store.get_node("app/api.py::safe#auth_check:authenticate")
    assert safe is not None and safe.attrs["on_failure"] == {"status": "propagates"}
