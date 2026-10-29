from vibesecure.l1.imports import RawImport, extract_imports
from vibesecure.l1.parse import parse_source
from vibesecure.l1.usage import UseSite, extract_uses


def analyse(path: str, source: str) -> tuple[list[RawImport], list[UseSite]]:
    pf = parse_source(path, source.encode())
    assert pf is not None
    imports = extract_imports(pf)
    return imports, extract_uses(pf, imports)


def uses_of(imports: list[RawImport], uses: list[UseSite], local: str) -> list[UseSite]:
    index = next(i for i, b in enumerate(imports) if b.local_name == local)
    return [u for u in uses if u.binding == index]


PY = '''
import os
import numpy as np
import unused_pkg
from anthropic import Anthropic as A, APIError
from typing import TYPE_CHECKING
import langchain.chat_models
from . import sibling
if TYPE_CHECKING:
    import types_only

client = A()

def shadows(np):
    return np.x()

def lazy_user():
    import lazy
    return lazy.go()

def annotated(msg: "types_only.T", other: unused_pkg.Thing = None):
    return 1

class MyError(APIError):
    pass

def work():
    reply = client.messages.create(model="m")
    llm = langchain.chat_models.init_chat_model("x")
    return llm.invoke("q")

try:
    import optional_dep
except ImportError:
    optional_dep = None
'''


def test_python_import_forms_and_context() -> None:
    imports, _ = analyse("app.py", PY)
    by_local = {b.local_name: b for b in imports if b.local_name}
    assert by_local["np"].specifier == "numpy" and by_local["np"].form == "module"
    assert by_local["A"].specifier == "anthropic" and by_local["A"].imported_name == "Anthropic"
    assert by_local["langchain"].specifier == "langchain.chat_models"
    assert by_local["sibling"].relative is True
    assert by_local["types_only"].type_only is True
    assert by_local["lazy"].lazy is True
    assert by_local["optional_dep"].optional is True
    assert by_local["os"].specifier == "os"


def test_python_use_sites_and_unused_imports() -> None:
    imports, uses = analyse("app.py", PY)
    assert uses_of(imports, uses, "unused_pkg")[0].kind == "annotation"  # only in a type position
    assert uses_of(imports, uses, "os") == []
    assert uses_of(imports, uses, "np") == []  # the only mention is a shadowing parameter
    assert [u.kind for u in uses_of(imports, uses, "lazy")] == ["call"]
    assert [u.kind for u in uses_of(imports, uses, "APIError")] == ["subclass"]
    chain_calls = [u for u in uses_of(imports, uses, "langchain") if u.kind == "call"]
    assert chain_calls[0].chain == "langchain.chat_models.init_chat_model"
    assert chain_calls[0].symbol == "work"


def test_python_instance_tracking() -> None:
    imports, uses = analyse("app.py", PY)
    a_uses = uses_of(imports, uses, "A")
    assert [u.via for u in a_uses].count("direct") == 1  # client = A()
    instance = [u for u in a_uses if u.via == "instance"]
    assert instance and instance[0].chain == "client.messages.create" and instance[0].kind == "call"
    lc = [u for u in uses_of(imports, uses, "langchain") if u.via == "instance"]
    assert lc and lc[0].chain == "llm.invoke"


def test_python_self_attribute_instances() -> None:
    src = '''
from openai import OpenAI

class Agent:
    def __init__(self):
        self.client = OpenAI()

    def run(self):
        return self.client.chat.completions.create(model="m")
'''
    imports, uses = analyse("agent.py", src)
    inst = [u for u in uses if u.via == "instance"]
    assert inst and inst[0].chain == "self.client.chat.completions.create"
    assert inst[0].symbol == "Agent.run"


def test_python_dynamic_import_is_recorded() -> None:
    src = 'import importlib\nmod = importlib.import_module("some_plugin")\n'
    imports, _ = analyse("p.py", src)
    dyn = [b for b in imports if b.form == "dynamic"]
    assert dyn and dyn[0].specifier == "some_plugin"


def test_python_dynamic_import_arguments_are_read() -> None:
    src = (
        "import importlib\n"
        'PLUGIN = "some_plugin"\n'
        "a = importlib.import_module(PLUGIN)\n"
        'b = importlib.import_module(f"langchain_{name}")\n'
        'c = __import__("plug_" + name)\n'
        'd = importlib.import_module(config["module"])\n'
        "e = importlib.import_module(OTHER)\n"
        "OTHER = pick()\n"
        "OTHER = pick2()\n"
    )
    imports, _ = analyse("p.py", src)
    a, b, c, d, e = [i for i in imports if i.form == "dynamic"]
    assert (a.specifier, a.constant) == ("some_plugin", True)
    assert (b.specifier, b.prefix, b.argument) == ("", "langchain_", 'f"langchain_{name}"')
    assert (c.specifier, c.prefix) == ("", "plug_")
    assert (d.specifier, d.prefix) == ("", None) and d.argument == 'config["module"]'
    assert (e.specifier, e.prefix) == ("", None)  # assigned twice: not a constant


def test_typescript_dynamic_load_arguments_are_read() -> None:
    src = (
        'const NAME = "some-plugin";\n'
        "const a = require(NAME);\n"
        "async function f(p: string) {\n"
        "  const b = await import(`@ai-sdk/${p}`);\n"
        '  const c = require("plug-" + p);\n'
        "  const d = require(p);\n"
        "}\n"
    )
    imports, _ = analyse("a.ts", src)
    a = next(i for i in imports if i.local_name == "a")
    assert (a.specifier, a.form, a.constant) == ("some-plugin", "module", True)
    dyn = [i for i in imports if i.form == "dynamic"]
    assert [(i.specifier, i.prefix) for i in dyn] == [("", "@ai-sdk/"), ("", "plug-"), ("", None)]


TS = '''
import OpenAI from "openai";
import { tool, type ToolSet } from "ai";
import * as fs from "node:fs";
import type { Request } from "express";
import "./polyfill";
import unusedDefault from "left-pad";
const { streamText: stream } = require("ai-cjs");
const axios = require("axios");
export { thing } from "reexported-pkg";

const client = new OpenAI({ apiKey: "x" });

export async function handler(req: Request) {
  const res = await client.chat.completions.create({ model: "m" });
  const t = tool({ description: "d" });
  fs.readFileSync("a");
  return stream({});
}

function shadow(axios: any) {
  return axios.get("u");
}

async function lazyLoad() {
  const m = await import("lazy-mod");
  return m;
}

const x: ToolSet = {};
'''


def test_typescript_import_forms() -> None:
    imports, _ = analyse("app.ts", TS)
    by_local = {b.local_name: b for b in imports if b.local_name}
    assert by_local["OpenAI"].imported_name == "default"
    assert by_local["tool"].specifier == "ai" and by_local["tool"].type_only is False
    assert by_local["ToolSet"].type_only is True
    assert by_local["Request"].type_only is True
    assert by_local["fs"].form == "namespace"
    assert by_local["stream"].imported_name == "streamText" and by_local["stream"].specifier == "ai-cjs"
    assert by_local["axios"].form == "module"
    assert any(b.form == "side_effect" and b.specifier == "./polyfill" for b in imports)
    assert any(b.form == "reexport" and b.specifier == "reexported-pkg" for b in imports)
    assert any(b.form == "dynamic" and b.specifier == "lazy-mod" for b in imports)


def test_typescript_use_sites_unused_and_instances() -> None:
    imports, uses = analyse("app.ts", TS)
    assert uses_of(imports, uses, "unusedDefault") == []
    assert uses_of(imports, uses, "axios") == []  # only a shadowing parameter mentions it
    assert [u.kind for u in uses_of(imports, uses, "tool") if u.via == "direct"] == ["call"]
    assert [u.kind for u in uses_of(imports, uses, "ToolSet")] == ["annotation"]
    assert [u.kind for u in uses_of(imports, uses, "stream")] == ["call"]
    openai = uses_of(imports, uses, "OpenAI")
    assert any(u.via == "direct" and u.kind == "call" for u in openai)
    inst = [u for u in openai if u.via == "instance"]
    assert inst and inst[0].chain == "client.chat.completions.create"
    assert inst[0].symbol == "handler"


def test_syntax_errors_do_not_crash() -> None:
    imports, uses = analyse("broken.py", "import os\ndef (:\n  os.path\n")
    assert imports and imports[0].specifier == "os"
    assert isinstance(uses, list)


def test_tsconfig_comment_stripper_keeps_comment_markers_inside_strings() -> None:
    from vibesecure.l1.inventory import _strip_json_comments

    text = '{\n  "paths": { "@/*": ["./src/*"] },\n\n  /* Linting */\n  "strict": true, // trailing\n}\n'
    import json

    data = json.loads(_strip_json_comments(text))
    assert data["paths"] == {"@/*": ["./src/*"]} and data["strict"] is True
