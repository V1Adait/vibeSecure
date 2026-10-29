"""Request and tool schemas: the typed parameters a handler or a tool is called with (P3).

A route handler's parameters are what the request gives it; a tool function's are what the model
chooses. Each parameter becomes a `RuntimeInput` node and the function gets a `reads_input` edge to
it. What is recorded is what the code declares, so a check can ask whether outside input meets any
declared shape before it is used:

- `type`: the annotation as written (`str`, `Item`, `NoteInput`), and whether there is one;
- `required` and `has_default`;
- `schema_class`: when the annotation names a class defined in the repo (a Python model or
  dataclass), that class, its bases as written, and its annotated fields with `required`.

Whether `BaseModel` or `@dataclass` actually validates, and whether a type annotation is enforced
at run time, depends on the framework: that is a fact about a library for the labelling stages, so
`schema_bases` is recorded and nothing is concluded here. Names the framework fills in (the
response, `next`, `Depends(...)` parameters) are not input and are left out, with the same list
the untrusted-flow stage uses. Tools: only functions the scan found registered as tools.

Not read: TypeScript interfaces and validator-library schemas (zod and the like) as fields; the
annotation text is kept, the shape behind it is not.
"""

import re
from dataclasses import dataclass, field
from typing import Any

from tree_sitter import Node as TsNode

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.flows import _dependency_params, config
from vibesecure.l1.parse import JS_FAMILY
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.resolve.controlflow import find_function
from vibesecure.l1.resolve.structure import Definition
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

MAX_FIELDS = 20
MAX_TYPE = 120
_NOT_SCHEMAS = frozenset({
    "str", "int", "float", "bool", "bytes", "list", "dict", "set", "tuple", "frozenset", "None", "Any", "Optional", "Union",
    "List", "Dict", "Set", "Tuple", "Sequence", "Mapping", "Iterable", "Callable", "Literal", "Annotated", "Request", "Response",
    "string", "number", "boolean", "object", "unknown", "any", "void", "undefined", "null", "Array", "Record", "Promise",
})  # fmt: skip
_IDENT = re.compile(r"[A-Za-z_]\w*")


@dataclass
class ParamInputs:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    request_params: int = 0
    tool_params: int = 0


@dataclass(frozen=True)
class _Param:
    name: str
    annotation: str
    has_default: bool
    optional: bool
    variadic: bool
    start_byte: int
    end_byte: int
    line: int


def _squash(text: str) -> str:
    return " ".join(text.split())[:MAX_TYPE]


def _annotation(text: str) -> str:
    return _squash(text.lstrip(":").strip())


def _python_params(pf_text: Any, fn: TsNode) -> list[_Param]:
    params = fn.child_by_field_name("parameters")
    out: list[_Param] = []
    for p in params.named_children if params is not None else ():
        t = p.type
        if t in ("keyword_separator", "positional_separator", "comment"):
            continue
        name_node = p if t == "identifier" else (p.child_by_field_name("name") or next((c for c in p.named_children if c.type == "identifier"), None))
        if t in ("list_splat_pattern", "dictionary_splat_pattern"):
            ident = next((c for c in p.named_children if c.type == "identifier"), None)
            out.append(_Param(pf_text(ident) if ident is not None else "", "", False, False, True, p.start_byte, p.end_byte, p.start_point[0] + 1))
            continue
        if name_node is None:
            continue
        if t == "typed_parameter" and p.named_children and p.named_children[0].type in ("list_splat_pattern", "dictionary_splat_pattern"):
            continue
        ann = p.child_by_field_name("type")
        out.append(_Param(pf_text(name_node), _annotation(pf_text(ann)) if ann is not None else "", t in ("default_parameter", "typed_default_parameter"),
                          False, False, p.start_byte, p.end_byte, p.start_point[0] + 1))  # fmt: skip
    return out


def _js_params(pf_text: Any, fn: TsNode) -> list[_Param]:
    params = fn.child_by_field_name("parameters")
    if params is None:  # `x => ...`
        single = fn.child_by_field_name("parameter")
        return [_Param(pf_text(single), "", False, False, False, single.start_byte, single.end_byte, single.start_point[0] + 1)] if single is not None else []
    out: list[_Param] = []
    for p in params.named_children:
        t = p.type
        if t == "comment":
            continue
        pattern = p.child_by_field_name("pattern") or p.child_by_field_name("left") or p
        ann = p.child_by_field_name("type")
        has_default = p.child_by_field_name("value") is not None or t == "assignment_pattern"
        if t == "rest_pattern" or (pattern is not None and pattern.type == "rest_pattern"):
            inner = next((c for c in (pattern if pattern is not None else p).named_children if c.type == "identifier"), None)
            out.append(_Param(pf_text(inner) if inner is not None else "", "", False, False, True, p.start_byte, p.end_byte, p.start_point[0] + 1))
            continue
        name = "".join(pf_text(pattern).split())[:60] if pattern is not None else ""
        out.append(_Param(name, _annotation(pf_text(ann)) if ann is not None else "", has_default, t == "optional_parameter", False,
                          p.start_byte, p.end_byte, p.start_point[0] + 1))  # fmt: skip
    return out


def _schema_fields(pf_text: Any, cls: TsNode) -> list[dict[str, Any]]:
    """Annotated attributes of a Python class body: `name: type` and `name: type = default`."""
    body = cls.child_by_field_name("body")
    fields: list[dict[str, Any]] = []
    for stmt in body.named_children if body is not None else ():
        a = stmt.named_children[0] if stmt.type == "expression_statement" and stmt.named_children else None
        if a is None or a.type != "assignment":
            continue
        left, ann = a.child_by_field_name("left"), a.child_by_field_name("type")
        if left is None or ann is None or left.type != "identifier":
            continue
        fields.append({"name": pf_text(left), "type": _annotation(pf_text(ann)), "required": a.child_by_field_name("right") is None})
    return fields[:MAX_FIELDS]


def _schema(cg: CodeGraph, annotation: str) -> tuple[Definition, list[dict[str, Any]]] | None:
    """The repo class a parameter's annotation names, with its fields."""
    for ident in _IDENT.findall(annotation):
        if ident in _NOT_SCHEMAS:
            continue
        matches = [d for d in cg.definitions.values() if d.kind == "class" and d.name == ident]
        if len(matches) != 1:
            continue  # unknown, or two classes share the name: not guessed
        d = matches[0]
        pf = cg.parsed.get(d.file)
        node = pf.root.descendant_for_byte_range(d.start_byte, d.end_byte) if pf is not None else None
        while node is not None and node.type not in ("class_definition", "decorated_definition"):
            node = node.parent
        if node is not None and node.type == "decorated_definition":
            node = node.child_by_field_name("definition")
        if pf is None or node is None or node.type != "class_definition":
            return d, []
        return d, _schema_fields(pf.text, node)
    return None


def _function_inputs(cg: CodeGraph, function: str, kind: str, trust: str, skipped: set[str], injected: set[str], out: ParamInputs) -> None:
    d = cg.definitions.get(function)
    pf = cg.parsed.get(d.file) if d is not None else None
    fn = find_function(pf, d.start_byte, d.end_byte) if pf is not None and d is not None else None
    if d is None or pf is None or fn is None:
        return
    js = pf.language in JS_FAMILY
    for p in (_js_params if js else _python_params)(pf.text, fn):
        if not p.name or p.name in skipped or p.name in injected:
            continue
        nid = f"input:{'request' if kind == 'request_param' else 'tool'}:{function}#{p.name}"
        schema = _schema(cg, p.annotation) if p.annotation and not js else None
        attrs: dict[str, Any] = {
            "kind": kind, "trust": trust, "function": function, "param": p.name, "type": p.annotation, "typed": bool(p.annotation),
            "required": not (p.has_default or p.optional or p.variadic), "has_default": p.has_default, "variadic": p.variadic,
            "owasp_asi": ["ASI01"] if kind == "request_param" else ["ASI02"],
        }  # fmt: skip
        if schema is not None:
            cls, fields = schema
            attrs.update({"schema_class": cls.id, "schema_bases": list(cls.bases), "schema_fields": fields})
        ev = Evidence(file=d.file, start_line=p.line, end_line=p.line, span=SyntaxSpan(node_type="parameter", start_byte=p.start_byte, end_byte=p.end_byte),
                      extraction_method=f"{'route handler' if kind == 'request_param' else 'tool function'} parameter")  # fmt: skip
        out.nodes.append(Node(id=nid, type=NodeType.RUNTIME_INPUT, name=f"{function.split('::', 1)[-1]} {p.name}", evidence=ev, confidence=0.9,
                              resolved_by=ResolvedBy.STATIC, attrs=attrs))  # fmt: skip
        out.edges.append(Edge(source=function, target=nid, type=EdgeType.READS_INPUT, evidence=ev, confidence=0.9, resolved_by=ResolvedBy.STATIC,
                              attrs={"how": "parameter", "kind": kind}))  # fmt: skip
        if kind == "request_param":
            out.request_params += 1
        else:
            out.tool_params += 1


def build_param_inputs(cg: CodeGraph, endpoints: list[EndpointDef], tool_functions: dict[str, str]) -> ParamInputs:
    out = ParamInputs()
    skipped = set(config().get("handler_params_skipped", []))
    handlers = sorted({ep.handler_id or f"{ep.file}::{ep.handler}" for ep in endpoints})
    for h in handlers:
        d = cg.definitions.get(h)
        if d is None:
            continue
        pf = cg.parsed.get(d.file)
        injected = _dependency_params(cg, h) if pf is not None and pf.language not in JS_FAMILY else set()
        _function_inputs(cg, h, "request_param", "attacker", skipped, injected, out)
    for fn in sorted(tool_functions):
        _function_inputs(cg, fn, "tool_param", "model", {"self", "cls"}, set(), out)
    return out
