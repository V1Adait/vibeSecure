"""Control flow: does a check stop the protected call when it fails?"""

import pytest

from vibesecure.l1.parse import JS_FAMILY, parse_source, walk
from vibesecure.l1.resolve.controlflow import (
    CFG,
    JS_FUNCTIONS,
    PY_FUNCTIONS,
    Enforcement,
    build_cfg,
    enforcement,
    failure_summary,
    find_function,
    function_facts,
    raises_from_behaviour,
)


def cfg_of(src: str, path: str = "a.py") -> CFG:
    pf = parse_source(path, src.encode())
    assert pf is not None
    functions = JS_FUNCTIONS if pf.language in JS_FAMILY else PY_FUNCTIONS
    fn = next(n for n in walk(pf.root) if n.type in functions)
    cfg = build_cfg(pf, fn)
    assert cfg is not None
    return cfg


def span(src: str, text: str) -> tuple[int, int]:
    start = src.encode().index(text.encode())
    return start, start + len(text.encode())


def judge(src: str, check: str, target: str, raises: bool | None = None, path: str = "a.py") -> Enforcement:
    return enforcement(cfg_of(src, path), span(src, check), span(src, target), raises)


# ---------------------------------------------------------------------------------------- Python


def test_a_raising_check_before_the_call_enforces() -> None:
    src = "def f(u):\n    require_auth(u)\n    delete(u)\n"
    assert judge(src, "require_auth(u)", "delete(u)", raises=True).status == "enforced"


def test_a_check_whose_result_is_dropped_changes_nothing() -> None:
    src = "def f(u):\n    is_allowed(u)\n    delete(u)\n"
    assert judge(src, "is_allowed(u)", "delete(u)").status == "result_ignored"
    assert judge(src, "is_allowed(u)", "delete(u)", raises=False).status == "result_ignored"


def test_if_not_check_return_enforces() -> None:
    src = "def f(u):\n    if not is_allowed(u):\n        return\n    delete(u)\n"
    result = judge(src, "is_allowed(u)", "delete(u)")
    assert result.status == "enforced" and result.enforced and not result.via_assert


def test_a_failing_branch_that_does_not_exit_lets_the_call_run() -> None:
    src = "def f(u):\n    if not is_allowed(u):\n        log('no')\n    delete(u)\n"
    result = judge(src, "is_allowed(u)", "delete(u)")
    assert result.status == "bypass_failure_continues" and not result.enforced
    assert result.witness and result.witness[-1].kind == "stmt"


def test_a_check_inside_an_if_is_skipped_when_the_if_is_false() -> None:
    src = "def f(u, debug):\n    if debug:\n        if not is_allowed(u):\n            return\n    delete(u)\n"
    result = judge(src, "is_allowed(u)", "delete(u)")
    assert result.status == "bypass_skipped"


def test_or_lets_the_call_run_without_the_check_and_and_does_not() -> None:
    skipped = "def f(u, admin):\n    if admin or is_allowed(u):\n        delete(u)\n"
    assert judge(skipped, "is_allowed(u)", "delete(u)").status == "bypass_skipped"
    held = "def f(u, ok):\n    if ok and is_allowed(u):\n        delete(u)\n"
    assert judge(held, "is_allowed(u)", "delete(u)").status == "enforced"


def test_the_call_in_the_else_of_a_failed_check_is_a_bypass() -> None:
    src = "def f(u):\n    if is_allowed(u):\n        pass\n    else:\n        delete(u)\n"
    assert judge(src, "is_allowed(u)", "delete(u)").enforced is False


def test_the_result_stored_in_a_name_and_tested_later_enforces() -> None:
    good = "def f(u):\n    ok = is_allowed(u)\n    if not ok:\n        raise PermissionError()\n    delete(u)\n"
    assert judge(good, "is_allowed(u)", "delete(u)").status == "enforced"
    never = "def f(u):\n    ok = is_allowed(u)\n    delete(u)\n"
    assert judge(never, "is_allowed(u)", "delete(u)").status == "assigned_not_tested"


def test_a_raising_check_whose_return_value_is_stored_but_never_tested_still_enforces() -> None:
    src = "def f(request):\n    user = require_login(request)\n    delete(request)\n"
    assert judge(src, "require_login(request)", "delete(request)", raises=True).status == "enforced"
    assert judge(src, "require_login(request)", "delete(request)", raises=None).status == "assigned_not_tested"  # not known to raise: the result is all there is


def test_none_checks_read_their_polarity() -> None:
    src = "def f(t):\n    user = get_user(t)\n    if user is None:\n        return\n    delete(user)\n"
    assert judge(src, "get_user(t)", "delete(user)").status == "enforced"
    inverse = "def f(t):\n    user = get_user(t)\n    if user is not None:\n        return\n    delete(user)\n"
    assert judge(inverse, "get_user(t)", "delete(user)").enforced is False
    direct = "def f(t):\n    if get_user(t) is None:\n        raise X()\n    delete(t)\n"
    assert judge(direct, "get_user(t)", "delete(t)").status == "enforced"


def test_a_test_we_cannot_read_is_reported_not_guessed() -> None:
    src = "def f(u):\n    if len(is_allowed(u)) > 0:\n        delete(u)\n"
    assert judge(src, "is_allowed(u)", "delete(u)").status == "unclear_test"


def test_an_exception_swallowed_by_a_handler_that_carries_on_is_a_bypass() -> None:
    swallowed = "def f(u):\n    try:\n        require_auth(u)\n    except Exception:\n        pass\n    delete(u)\n"
    result = judge(swallowed, "require_auth(u)", "delete(u)", raises=True)
    assert result.status == "bypass_swallowed" and not result.maybe
    stops = "def f(u):\n    try:\n        require_auth(u)\n    except Exception:\n        return\n    delete(u)\n"
    assert judge(stops, "require_auth(u)", "delete(u)", raises=True).status == "enforced"
    reraise = "def f(u):\n    try:\n        require_auth(u)\n    except Exception:\n        raise\n    delete(u)\n"
    assert judge(reraise, "require_auth(u)", "delete(u)", raises=True).status == "enforced"


def test_a_typed_handler_is_marked_as_maybe() -> None:
    src = "def f(u):\n    try:\n        require_auth(u)\n    except ValueError:\n        pass\n    delete(u)\n"
    result = judge(src, "require_auth(u)", "delete(u)", raises=True)
    assert result.status == "bypass_swallowed" and result.maybe


def test_the_call_inside_the_try_after_the_check_is_enforced() -> None:
    src = "def f(u):\n    try:\n        require_auth(u)\n        delete(u)\n    except Exception:\n        log()\n"
    assert judge(src, "require_auth(u)", "delete(u)", raises=True).status == "enforced"


def test_a_return_inside_try_does_not_fall_through_the_finally() -> None:
    src = (
        "def f(u):\n"
        "    try:\n"
        "        if not is_allowed(u):\n"
        "            return\n"
        "    finally:\n"
        "        cleanup()\n"
        "    delete(u)\n"
    )
    assert judge(src, "is_allowed(u)", "delete(u)").status == "enforced"


def test_continue_and_break_leave_the_call_unreached() -> None:
    skip = "def f(xs):\n    for x in xs:\n        if not is_allowed(x):\n            continue\n        delete(x)\n"
    assert judge(skip, "is_allowed(x)", "delete(x)").status == "enforced"
    after = "def f(xs):\n    for x in xs:\n        if not is_allowed(x):\n            break\n    delete(xs)\n"
    assert judge(after, "is_allowed(x)", "delete(xs)").enforced is False  # a loop over nothing never checks


def test_assert_enforces_but_is_marked_because_python_can_drop_it() -> None:
    src = "def f(u):\n    assert is_allowed(u)\n    delete(u)\n"
    result = judge(src, "is_allowed(u)", "delete(u)")
    assert result.status == "enforced" and result.via_assert


def test_a_check_in_the_part_of_an_expression_that_runs_only_sometimes() -> None:
    src = "def f(u, flag):\n    ok = flag and is_allowed(u)\n    delete(u)\n"
    assert judge(src, "is_allowed(u)", "delete(u)", raises=True).status == "conditional"


def test_the_call_before_the_check_is_not_protected() -> None:
    src = "def f(u):\n    delete(u)\n    require_auth(u)\n"
    assert judge(src, "require_auth(u)", "delete(u)", raises=True).enforced is False


def test_a_call_that_cannot_be_reached_or_is_not_in_the_function() -> None:
    dead = "def f(u):\n    require_auth(u)\n    return\n    delete(u)\n"
    assert judge(dead, "require_auth(u)", "delete(u)", raises=True).status == "unreachable"
    other = "def f(u):\n    require_auth(u)\n\ndef g(u):\n    delete(u)\n"
    assert judge(other, "require_auth(u)", "delete(u)", raises=True).status == "unlocated"


def test_try_else_and_while_loops() -> None:
    src = (
        "def f(u):\n"
        "    while True:\n"
        "        if not is_allowed(u):\n"
        "            return\n"
        "        break\n"
        "    delete(u)\n"
    )
    assert judge(src, "is_allowed(u)", "delete(u)").status == "enforced"


def test_the_result_does_not_change_when_lines_are_added_above() -> None:
    body = "def f(u):\n    if not is_allowed(u):\n        log('x')\n    delete(u)\n"
    first = judge(body, "is_allowed(u)", "delete(u)")
    shifted = judge("# a\n# b\nimport os\n\n" + body, "is_allowed(u)", "delete(u)")
    assert (first.status, first.enforced) == (shifted.status, shifted.enforced)


def test_function_facts_count_the_shape_of_the_function() -> None:
    src = (
        "def f(u):\n"
        "    if not u:\n"
        "        raise ValueError()\n"
        "    for x in u:\n"
        "        pass\n"
        "    try:\n"
        "        go()\n"
        "    except Exception:\n"
        "        return\n"
        "    assert u\n"
    )
    facts = function_facts(cfg_of(src))
    assert facts["raises"] == 1 and facts["loops"] == 1 and facts["handlers"] == 1 and facts["asserts"] == 1
    assert facts["branches"] == 2 and facts["early_exits"] == 2


def test_a_huge_function_is_not_modelled() -> None:
    src = "def f(u):\n" + "".join(f"    if a{i}:\n        b{i}()\n" for i in range(2600))
    pf = parse_source("a.py", src.encode())
    assert pf is not None
    fn = next(n for n in walk(pf.root) if n.type == "function_definition")
    assert build_cfg(pf, fn) is None


def test_find_function_wants_the_exact_span_and_unwraps_decorators() -> None:
    src = "def f(u):\n    delete(u)\n\n@route\ndef g(u):\n    other(u)\n"
    pf = parse_source("a.py", src.encode())
    assert pf is not None
    plain = span(src, "def f(u):\n    delete(u)")
    fn = find_function(pf, *plain)
    assert fn is not None and pf.text(fn).startswith("def f")
    decorated = span(src, "@route\ndef g(u):\n    other(u)")
    fn = find_function(pf, *decorated)
    assert fn is not None and pf.text(fn).startswith("def g")
    assert find_function(pf, *span(src, "other(u)")) is None  # inside g, but not g's span


# ----------------------------------------------------------------------------- JavaScript / TypeScript


@pytest.mark.parametrize("path", ["a.js", "a.ts"])
def test_js_negated_await_check_with_return(path: str) -> None:
    src = "async function f(u) {\n  if (!(await isAllowed(u))) {\n    return;\n  }\n  remove(u);\n}\n"
    assert judge(src, "isAllowed(u)", "remove(u)", path=path).status == "enforced"


def test_js_failing_branch_that_only_logs_is_a_bypass() -> None:
    src = "function f(u) {\n  if (!isAllowed(u)) {\n    log('no');\n  }\n  remove(u);\n}\n"
    assert judge(src, "isAllowed(u)", "remove(u)", path="a.js").status == "bypass_failure_continues"


def test_js_short_circuit_conditions() -> None:
    held = "function f(u) {\n  if (!u || !isAllowed(u)) {\n    return;\n  }\n  remove(u);\n}\n"
    assert judge(held, "isAllowed(u)", "remove(u)", path="a.js").status == "enforced"
    skipped = "function f(u, admin) {\n  if (admin || isAllowed(u)) {\n    remove(u);\n  }\n}\n"
    assert judge(skipped, "isAllowed(u)", "remove(u)", path="a.js").status == "bypass_skipped"


def test_js_try_catch_that_swallows_a_thrown_check() -> None:
    swallowed = "async function f(u) {\n  try {\n    await requireAuth(u);\n  } catch (e) {\n    console.log(e);\n  }\n  remove(u);\n}\n"
    assert judge(swallowed, "requireAuth(u)", "remove(u)", raises=True, path="a.ts").status == "bypass_swallowed"
    rethrown = "async function f(u) {\n  try {\n    await requireAuth(u);\n  } catch (e) {\n    throw e;\n  }\n  remove(u);\n}\n"
    assert judge(rethrown, "requireAuth(u)", "remove(u)", raises=True, path="a.ts").status == "enforced"


def test_js_comparison_with_false_and_null() -> None:
    src = "function f(u) {\n  if (isAllowed(u) === false) {\n    throw new Error('no');\n  }\n  remove(u);\n}\n"
    assert judge(src, "isAllowed(u)", "remove(u)", path="a.js").status == "enforced"
    nul = "function f(t) {\n  const user = getUser(t);\n  if (user == null) {\n    return;\n  }\n  remove(user);\n}\n"
    assert judge(nul, "getUser(t)", "remove(user)", path="a.js").status == "enforced"


def test_js_loops_switch_and_labels() -> None:
    loop = "function f(xs) {\n  for (const x of xs) {\n    if (!isAllowed(x)) continue;\n    remove(x);\n  }\n}\n"
    assert judge(loop, "isAllowed(x)", "remove(x)", path="a.js").status == "enforced"
    switch = "function f(u, k) {\n  switch (k) {\n    case 1:\n      remove(u);\n      break;\n    default:\n      isAllowed(u);\n  }\n}\n"
    assert judge(switch, "isAllowed(u)", "remove(u)", raises=True, path="a.js").enforced is False
    outer = "function f(xs) {\n  outer: for (const a of xs) {\n    for (const b of a) {\n      if (!isAllowed(b)) continue outer;\n      remove(b);\n    }\n  }\n}\n"
    assert judge(outer, "isAllowed(b)", "remove(b)", path="a.js").status == "enforced"


def test_js_for_while_and_finally() -> None:
    src = "function f(u) {\n  for (let i = 0; i < 3; i++) {\n    if (!isAllowed(u)) { return; }\n  }\n  remove(u);\n}\n"
    assert judge(src, "isAllowed(u)", "remove(u)", path="a.js").enforced is False  # zero iterations never check
    fin = "function f(u) {\n  try {\n    if (!isAllowed(u)) { return; }\n  } finally {\n    cleanup();\n  }\n  remove(u);\n}\n"
    assert judge(fin, "isAllowed(u)", "remove(u)", path="a.js").status == "enforced"
    do = "function f(u) {\n  do {\n    if (!isAllowed(u)) { return; }\n  } while (more());\n  remove(u);\n}\n"
    assert judge(do, "isAllowed(u)", "remove(u)", path="a.js").status == "enforced"


def test_js_ternary_and_concise_arrow() -> None:
    src = "function f(u, a) {\n  const t = a ? isAllowed(u) : 0;\n  remove(u);\n}\n"
    assert judge(src, "isAllowed(u)", "remove(u)", raises=True, path="a.js").status == "conditional"
    arrow = "const f = (u) => remove(u);\n"
    assert cfg_of(arrow, "a.js").node_at(span(arrow, "remove(u)")) is not None


# --------------------------------------------------------------------------- failure behaviour


def failure(src: str, path: str = "a.py") -> dict[str, object]:
    return failure_summary(cfg_of(src, path))


def test_a_function_that_raises_says_what_it_raises() -> None:
    f = failure('def f(k):\n    if not k:\n        raise KeyError("missing")\n    return k\n')
    assert f["behaviour"] == "raises" and f["raises"] == ["KeyError"] and f["returns"] == {"value": 1}


def test_a_function_that_says_no_by_returning_false() -> None:
    f = failure("def ok(u):\n    if u is None:\n        return False\n    return True\n")
    assert f["behaviour"] == "returns_false" and f["returns"] == {"false": 1, "true": 1} and f["raises"] == []


def test_a_comparison_or_boolean_expression_is_a_predicate_that_fails_by_returning_false() -> None:
    assert failure('def is_admin(u):\n    return u == "root"\n')["behaviour"] == "returns_false"
    assert failure("def both(a, b):\n    return a and not b\n")["returns"] == {"predicate": 1}
    assert failure("def add(a):\n    return a + 1\n")["behaviour"] == "none_seen"


def test_raising_and_returning_false_is_mixed() -> None:
    f = failure("def f(u):\n    if u is None:\n        raise ValueError()\n    if not u.ok:\n        return False\n    return True\n")
    assert f["behaviour"] == "mixed" and f["raises"] == ["ValueError"]


def test_falling_off_the_end_with_a_value_elsewhere_is_a_none_answer() -> None:
    f = failure("def f(x):\n    if x:\n        return 1\n")
    assert f["returns"] == {"nothing": 1, "value": 1} and f["behaviour"] == "returns_false"
    assert failure("def g(x):\n    print(x)\n")["behaviour"] == "returns_nothing"


def test_a_raise_caught_by_a_catch_all_handler_is_not_sent_out_and_the_handler_swallows() -> None:
    f = failure("def f():\n    try:\n        raise ValueError()\n    except Exception:\n        pass\n    return 1\n")
    assert f["raises"] == [] and f["handlers"] == 1 and f["swallowing_handlers"] == 1 and f["behaviour"] == "none_seen"


def test_a_typed_handler_is_not_assumed_to_catch_it() -> None:
    f = failure("def f():\n    try:\n        raise PermissionError()\n    except ValueError:\n        pass\n    return 1\n")
    assert f["raises"] == ["PermissionError"]


def test_a_handler_that_reraises_does_not_swallow() -> None:
    f = failure("def f():\n    try:\n        go()\n    except Exception:\n        raise\n    return 1\n")
    assert f["raises"] == ["(re-raised)"] and f["swallowing_handlers"] == 0 and f["behaviour"] == "raises"


def test_a_handler_that_returns_a_default_swallows() -> None:
    f = failure("def f():\n    try:\n        return go()\n    except Exception:\n        return None\n")
    assert f["swallowing_handlers"] == 1 and f["returns"] == {"nothing": 1, "value": 1} and f["behaviour"] == "returns_false"


def test_javascript_throw_and_arrow_expressions() -> None:
    f = failure('function f(k) {\n  if (!k) throw new Error("missing");\n  return k;\n}\n', "a.js")
    assert f["behaviour"] == "raises" and f["raises"] == ["Error"]
    assert failure('const g = (u) => u === "root";\n', "a.js")["behaviour"] == "returns_false"
    assert failure("const h = (u) => u + 1;\n", "a.js")["behaviour"] == "none_seen"
    assert failure("function k(x) { return null; }\n", "a.js")["behaviour"] == "returns_nothing"


def test_unreachable_code_does_not_count() -> None:
    f = failure("def f():\n    return 1\n    raise ValueError()\n")
    assert f["raises"] == [] and f["behaviour"] == "none_seen"


def test_the_behaviour_becomes_the_raises_argument_of_the_enforcement_query() -> None:
    assert raises_from_behaviour("raises") is True and raises_from_behaviour("returns_false") is False
    assert [raises_from_behaviour(b) for b in ("mixed", "none_seen", "returns_nothing", "unknown")] == [None] * 4
