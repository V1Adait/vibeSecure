"""CLI entry point. Every front door wraps this engine; no logic lives only in a front door."""

import argparse
import json
import sys
import webbrowser
from collections import Counter
from time import perf_counter
from collections.abc import Sequence
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, default_cache_dir
from vibesecure.cli import chat_context, chats, memory
from vibesecure.cli.runs import record_run
from vibesecure.cli.settings import clean, load_settings
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.binaries import Fetcher, download
from vibesecure.l0.coverage import list_files
from vibesecure.l0.scan import L0Result, run_l0
from vibesecure.l0.scope import split_scope
from vibesecure.l0.types import RAN
from vibesecure.l1.capabilities import AI_CAPABILITIES, Capability
from vibesecure.l1.gaps import ANALYSIS_FAILED
from vibesecure.l1.inventory import PackageState
from vibesecure.l1.labels import summary as label_summary
from vibesecure.l1.pending import count_by_kind
from vibesecure.l1.harness.agents import AgentContext
from vibesecure.l1.harness.roles import ask_for_roles
from vibesecure.l1.resolvers.dispatch import ask_for_blocked
from vibesecure.l1.answers import SCHEMAS, AnswerRejected, AnswerStore
from vibesecure.l1.review import answer as record_answer, next_items, verdict as review_verdict, write_pending
from vibesecure.l1.pipeline import L1Result, ModelSetup, model_setup, redactions, run_l1
from vibesecure.l2 import L2Result, run_l2
from vibesecure.graph.atoms import build_atom_graph
from vibesecure.graph.view import SecurityView, build_security_view
from vibesecure.report.html import HTML_FILE, write_html
from vibesecure.report.json_report import SUMMARY_FILE
from vibesecure.report.summary import build_facts, narrate, page_summary
from vibesecure.report.json_report import GRAPH_FILE, REPORT_FILE, write_outputs
from vibesecure.report.terminal import KINDS, format_node, format_paths, format_verdict, format_view
from vibesecure.report.verdict import combined_verdict
from vibesecure.l1.registry import Fetch, http_fetch
from vibesecure.l1.timing import PhaseClock
from vibesecure.l1.resolve.tsbinary import ensure_tsserver
from vibesecure.l1.sql.pgbinary import ensure_pglast
from vibesecure.l1.harness.mcp_scanner import NOTHING_TO_CHECK, ensure_mcp_scanner
from vibesecure.model.budget import Budget
from vibesecure.schema.finding import SEVERITY_RANK

EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3


def print_summary(result: L0Result) -> None:
    print(f"\nCode scanners (L0): {result.verdict()}\n")
    print("Tools:")
    for run in result.runs:
        mark = "ok " if run.status in RAN else "!! "
        version = f" {run.version}" if run.version else ""
        detail = f" - {run.detail}" if run.detail else ""
        print(f"  {mark}{run.tool}{version}: {run.status.value}{detail}")
        for warning in run.warnings:
            print(f"       note: {warning}")
    print("\nCoverage by language (files / analysed by code scanner):")
    for lang in result.coverage.languages:
        print(f"  tier {lang.tier}  {lang.language:<12} {lang.files:>4} / {lang.analysed}")
    if result.coverage.vendored_count:
        print(f"  ({result.coverage.vendored_count} vendored/generated files not counted as gaps)")
    gaps = result.coverage.gap_files
    if gaps:
        print(f"\nNot analysed ({len(gaps)} file(s)):")
        for gap in gaps[:25]:
            print(f"  {gap.path}: {gap.gaps[0]}")
        if len(gaps) > 25:
            print(f"  ... and {len(gaps) - 25} more")
    shown = result.project_findings
    print(f"\nFindings in project code ({len(shown)}):")
    for f in shown[:100]:
        tools = ", ".join(sorted({s.tool for s in f.sources}))
        print(f"  [{f.severity.value:<8}] {f.evidence.file}:{f.evidence.start_line}  {f.title}  ({tools})")
    if len(shown) > 100:
        print(f"  ... and {len(shown) - 100} more")
    if result.vendored_findings:
        print(
            f"\n{len(result.vendored_findings)} more finding(s) are inside vendored/dependency "
            "folders (node_modules, .venv, dist, ...); stored with attrs.vendored=true."
        )


_SYSTEM_CAPABILITIES = frozenset(
    {Capability.CODE_EXEC, Capability.SHELL, Capability.BROWSER_AUTOMATION, Capability.HTTP_SERVER,
     Capability.DB_CLIENT, Capability.DESERIALIZATION, Capability.SECRETS_ACCESS, Capability.AUTH}
)  # fmt: skip


def _component_lines(l1: L1Result, wanted: frozenset[Capability]) -> list[str]:
    lines: list[str] = []
    for c in l1.classified:
        caps = [x for x in c.capabilities if x.tag in wanted]
        if not caps:
            continue
        tags = ", ".join(f"{x.tag.value}{'?' if x.conflicting or not x.code_backed else ''}" for x in caps)
        pkg = l1.inventory.package(c.key)
        uses = f", {pkg.use_count} use(s) in {len(pkg.import_files)} file(s)" if pkg else ""
        lines.append(f"  {c.key:<34} {tags}  (confidence {c.confidence}{uses})")
        for note in c.second_opinion_notes[:2]:
            lines.append(f"      note: {note}")
    return lines


def print_l1(l1: L1Result) -> None:
    done, needed = l1.mapped
    inv = l1.inventory
    print("\nRepo map")
    print(f"  models: {l1.models.note}")
    print(f"  {inv.files_analysed} source files analysed; {l1.link.summary()}")
    comps = ", ".join(f"{c.root} ({c.kind}{': ' + '/'.join(c.languages) if c.languages else ''}, {c.files} files)" for c in l1.components if c.files)
    print(f"  components: {comps or 'none'}")
    deps = l1.dependencies
    if deps:
        print(f"  dependency tree: {len(deps)} locked package(s), {sum(d.direct for d in deps.values())} direct, "
              f"{sum(d.dev for d in deps.values())} only needed for development")  # fmt: skip
    envs = l1.env_inputs
    if envs:
        late_secret = [e.name for e in envs if e.secret_like and e.empty_when_missing and not e.required]
        print(f"  environment variables: {len(envs)} read; {sum(e.required for e in envs)} fail loudly when missing "
              f"({sum(e.validated_at_startup for e in envs)} at startup), {sum(e.empty_when_missing for e in envs)} carry on empty, "
              f"{sum(e.has_default for e in envs)} have a default")  # fmt: skip
        if late_secret:
            print(f"    secret-like and silently empty when missing: {', '.join(late_secret[:8])}" + (" ..." if len(late_secret) > 8 else ""))
    if l1.launch_points:
        kinds = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in sorted(Counter(p.kind for p in l1.launch_points).items()))
        print(f"  other entry points (not routes): {len({p.function for p in l1.launch_points})} function(s): {kinds}")
    if l1.pending:
        kinds = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in count_by_kind(l1.pending).items())
        by_source = ", ".join(f"{n} from {s}" for s, n in l1.labels.by_source().items()) or "none"
        print(f"  unreviewed: {len(l1.pending)} item(s) wait for a model key or your coding agent ({kinds}); library calls labelled: {by_source}")
    if l1.harness.roles.candidates:
        print(f"  role labels (repo functions that are checks): {l1.harness.roles.summary()}"
              + ("  (set OPENROUTER_API_KEY to review them)" if l1.models.adapter is None and l1.harness.roles.unreviewed else ""))  # fmt: skip
    if l1.test_intent:
        cases = len({t for i in l1.test_intent.values() for t in i.tests})
        raising = sum(any(k == "raises" for k, _ in i.expects) for i in l1.test_intent.values())
        print(f"  tests as intent: {cases} test(s) exercise {len(l1.test_intent)} function(s); {raising} are expected to raise in some case")
    flags = l1.cli_inputs.flags
    if flags:
        loud = [f.name for f in flags if f.secret_like]
        print(f"  command-line flags: {len(flags)} declared, {sum(f.required for f in flags)} required"
              + (f"; secret-like (visible in the process list): {', '.join(loud[:6])}" if loud else ""))  # fmt: skip
    mcp = l1.mcp_scan
    print(f"  tool descriptions and prompts (mcp-scanner, static): " + (f"{mcp.tools_scanned} tool(s) and {mcp.prompts_scanned} prompt(s) checked, {len(mcp.findings)} flagged" if mcp.ran else f"not run ({mcp.not_run_reason})"))
    for f in mcp.findings[:5]:
        print(f"    [{f.severity.value}] {f.message[:140]}")
    print(f"  package registry: {l1.registry.summary()}")
    for f in l1.registry.findings[:10]:
        print(f"    [{f.severity.value}] {f.title} ({f.evidence.file}:{f.evidence.start_line})")
    for note in [*l1.registry.notes[:5], *l1.registry.not_checked[:5]]:
        print(f"    note: {note}")
    hint = "  (set OPENROUTER_API_KEY for the rest)" if l1.models.adapter is None and needed else ""
    print(f"  packages classified: {done}/{needed} that the code uses{hint}")
    cg = l1.code_graph
    if cg is not None and (cg.stats.python_files or cg.stats.js_files):
        st = cg.stats
        print(f"  call graph: {st.summary()}")
        print(f"    edges by how they were found: {', '.join(f'{v} {k}' for k, v in st.edges_by_kind.most_common())}")
        if st.excluded:
            first = next(iter(st.excluded.items()))
            print(f"    {len(st.excluded)} file(s) mapped by names only (e.g. {first[0]}: {first[1]})")
        if st.ts_queries:
            print(f"    TypeScript {st.ts_version or 'server'}: {st.ts_resolved} of {st.ts_queries} unplaced TS/JS calls resolved" + (f", {st.ts_failed} unanswered" if st.ts_failed else ""))
        for failure in st.failures[:1]:
            print(f"    type analysis failed, names only: {failure}")
    print(f"  library calls: {label_summary(l1.labels)}")
    ops = l1.operations
    if ops.nodes:
        made = ", ".join(f"{v} {k}" for k, v in sorted(ops.by_operation.items(), key=lambda kv: -kv[1]))
        print(f"    harness nodes from them: {made}" + (f"; {ops.tools} tool(s)" if ops.tools else ""))
    for d in ops.doubtful[:3]:
        print(f"    doubtful, not mapped: {d}")
    if len(ops.doubtful) > 3:
        print(f"    ... and {len(ops.doubtful) - 3} more doubtful label(s)")
    print(f"  agent anatomy: {l1.harness.summary()}")
    by_kind = {k.removeprefix("flows_").replace("_", " "): v for k, v in l1.harness.counts.items() if k.startswith("flows_")}
    if by_kind:
        print(f"    untrusted data reaches risky calls from: {', '.join(f'{v} {k}' for k, v in sorted(by_kind.items(), key=lambda kv: -kv[1]))}")
    for gap in l1.harness.gaps[:5]:
        print(f"    gap: {gap}")
    if len(l1.harness.gaps) > 5:
        print(f"    ... and {len(l1.harness.gaps) - 5} more gap(s)")
    if l1.endpoints:
        unconfirmed = sum(1 for e in l1.endpoints if not e.confirmed)
        by_convention = sum(1 for e in l1.endpoints if e.convention)
        notes = [f"{unconfirmed} by shape only: the framework is not classified"] if unconfirmed else []
        if by_convention:
            notes.append(f"{by_convention} from file layout ({', '.join(l1.entry.conventions)})")
        print(f"  routes: {len(l1.endpoints)}" + (f" ({'; '.join(notes)})" if notes else ""))
        guarded = {g.attrs.get("route") for g in l1.entry.guards if g.type.value == "guarded_by"}
        if l1.entry.guards:
            print(f"    {len(guarded)} route(s) with middleware before them, {len(l1.entry.guards)} middleware link(s)")
    for gap in l1.entry.gaps[:3]:
        print(f"    gap: {gap}")
    if l1.timings:
        print(f"  time and model cost by phase: {PhaseClock(l1.timings, dollars=l1.dollars).summary()}")
        if l1.code_graph is not None and l1.code_graph.stats.timings:
            print(f"    inside the call graph: {PhaseClock(l1.code_graph.stats.timings).summary()}")
    cfg = l1.config
    if cfg.containers or cfg.services or cfg.workflows or cfg.iac_files:
        docker = sum(1 for c in cfg.containers if c.kind == "dockerfile")
        weak = sum(1 for c in cfg.containers if c.runs_as_root or c.privileged or c.host_network or c.baked_secrets) + sum(1 for x in cfg.services if x.privileged)
        parts = [f"{docker} Dockerfile(s)", f"{len(cfg.containers) - docker} Kubernetes container(s)", f"{len(cfg.services)} compose service(s)", f"{len(cfg.workflows)} workflow(s)"]
        print(f"  infrastructure: {', '.join(p for p in parts if not p.startswith('0 '))}"
              + (f"; {weak} run as root, privileged, on the host network or with a secret baked in" if weak else "")
              + (f"; {len(cfg.iac_files)} infrastructure-as-code file(s) listed only (scanned by Trivy, not read)" if cfg.iac_files else ""))  # fmt: skip
    if l1.ledger.gaps:
        e = l1.harness.entries
        entries = f"; uncalled functions: {len(e.found)} proven entry point(s), {e.rejected} claim(s) rejected" if e.asked else ""
        print(f"  {l1.residue.placement()}")
        print(f"  not placed: {l1.ledger.summary()}; model step: {l1.residue.summary()}{entries}")
        if l1.budget.by_kind:
            secs = l1.budget.seconds_by_kind
            print("  model use by step: " + ", ".join(f"{k} {n} call(s) ${c:.4f} ({secs.get(k, 0.0):.0f}s of calls)" for k, (n, c) in sorted(l1.budget.by_kind.items())))
    if l1.schema.files:
        print(f"  database schema: {l1.schema.summary()}")
    sides = l1.sides
    if sides.files or sides.unknown:
        print(f"  where TS/JS code runs: {sides.summary()}")
        if sides.browser_entries:
            more = f" (+{len(sides.browser_entries) - 3} more)" if len(sides.browser_entries) > 3 else ""
            print(f"    browser entry files: {', '.join(sides.browser_entries[:3])}{more}")
        if sides.browser_calls:
            by_pkg = Counter(c.package.split(":", 1)[-1] for c in sides.browser_calls)
            print(f"    library calls from browser code: {', '.join(f'{k} ({v})' for k, v in by_pkg.most_common(6))}")
        exposed = [v for v in l1.config.env_vars if sides.env_attrs(v)["exposed_to_browser"]]
        if exposed:
            names = ", ".join(f"{v.name}{' (secret-like)' if v.secret_like else ''}" for v in exposed[:6])
            print(f"    env vars in the browser bundle: {names}")
        for note in sides.notes:
            print(f"    note: {note}")
    ai =_component_lines(l1, AI_CAPABILITIES)
    print("\nAI components found (packages the code uses; ? = the evidence is weaker):")
    print("\n".join(ai) if ai else "  none found")
    system = _component_lines(l1, _SYSTEM_CAPABILITIES)
    if system:
        print("\nExecution, exposure and data access:")
        print("\n".join(system))
    undeclared = [p.display for p in inv.packages if p.undeclared]
    if undeclared:
        print(f"\nImported but not declared in any manifest: {', '.join(undeclared)}")
    unused = [p.display for p in inv.packages if p.state == PackageState.IMPORTED_UNUSED]
    if unused:
        print(f"Imported but never used: {', '.join(unused)}")
    declared_only = [p.display for p in inv.packages if p.state == PackageState.DECLARED_ONLY]
    if declared_only:
        print(f"Declared but never imported: {', '.join(declared_only)}")
    proposals = sorted({f"{x.proposed_tag} ({c.key})" for c in l1.classified for x in c.capabilities if x.proposed_tag})
    if proposals:
        print(f"Proposed new capability tags (not yet in the vocabulary): {', '.join(proposals[:12])}")
    print(f"Model use: {l1.budget.summary()}")
    for warning in inv.warnings[:5]:
        print(f"  warning: {warning}")


def exit_code(l0_complete: bool, l0_findings: int, l2: L2Result, l1_findings: int = 0, l1_complete: bool = True) -> int:
    """Findings win; otherwise a scan where any scanner or check did not run is never reported clean."""
    if l2.findings or l0_findings or l1_findings:
        return EXIT_FINDINGS
    return EXIT_INCOMPLETE if (not l0_complete or l2.not_run or not l1_complete) else EXIT_CLEAN


def print_l2(l2: L2Result) -> None:
    print(f"\nL2 checks (paths through the repo map): {l2.summary()}")
    for f in sorted(l2.findings, key=lambda f: (-SEVERITY_RANK[f.severity], -f.confidence, f.id))[:25]:
        flags = f"confidence {f.confidence:.2f}" + (", needs verification" if f.needs_verification else "") + f", fix: {f.fix_type.value}"
        print(f"  [{f.severity.value:<8}] {f.evidence.file}:{f.evidence.start_line}  {f.message}  ({flags})")
    if len(l2.findings) > 25:
        print(f"  ... and {len(l2.findings) - 25} more")
    for r in l2.not_run:
        print(f"  not run: {r.check_id}: {r.not_run}")
    for r in l2.runs:
        if r.coverage and not r.not_run:
            print(f"  looked at ({r.check_id}): {r.coverage}")
    if l2.pending:
        print(f"  {len(l2.pending)} possible finding(s) nobody has read yet (a model key or your coding agent can judge them)")
    for finding, quote in l2.suppressed[:5]:
        print(f"  suppressed: {finding.message[:100]} (the code shown prevents it: {quote[:80]})")


def scan(
    target: Path,
    out_dir: Path,
    cache_dir: Path | None = None,
    fetch: Fetcher = download,
    rules_dir: Path | None = None,
    models: ModelSetup | None = None,
    use_model: bool = True,
    metadata_fetch: Fetch | None = http_fetch,
    typescript_server: bool = False,
    sql_parser: bool = False,
    mcp_descriptions: bool = False,
    max_cost_usd: float | None = None,
) -> int:
    target = target.resolve()
    out_dir = out_dir.resolve()
    if not target.is_dir():
        print(f"error: {target} is not a directory", file=sys.stderr)
        return EXIT_USAGE
    if out_dir == target or target in out_dir.parents:
        print("error: the output directory must be outside the scanned repo", file=sys.stderr)
        return EXIT_USAGE
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = cache_dir or default_cache_dir()
    store = SqliteGraphStore(out_dir / "graph.db")
    cache = ContentHashCache(out_dir / "cache")
    answers = AnswerStore.in_dir(out_dir)  # what the user's coding agent answered on an earlier pass
    try:
        print(f"Scanning {len(list_files(target))} files: running the L0 scanners first...", file=sys.stderr, flush=True)
        started = perf_counter()
        result = run_l0(target, out_dir / "l0", cache_dir, rules_dir=rules_dir, fetch=fetch)
        l0_seconds = perf_counter() - started
        # The flag wins over the saved Settings value; clean() keeps either one inside 0..ceiling.
        cap = float(clean({"scan_cap_usd": max_cost_usd})["scan_cap_usd"] if max_cost_usd is not None else load_settings(cache_dir)["scan_cap_usd"])
        budget = Budget(max_cost_usd=cap, hard_cap_usd=cap)  # one cap for both passes
        setup = models or model_setup(use_model)

        def one_pass(graph: SqliteGraphStore) -> tuple[L1Result, L2Result, float]:
            l1_ = run_l1(
                target, list_files(target), graph, cache, l0=result,
                models=setup, fetch=metadata_fetch, work_dir=cache_dir / "work", budget=budget,
                ts_server=(lambda: ensure_tsserver(cache_dir, fetch)) if typescript_server else None,
                pglast=(lambda: ensure_pglast(cache_dir, fetch)) if sql_parser else None,
                mcp_scanner=(lambda: ensure_mcp_scanner(cache_dir)) if mcp_descriptions else None,
                progress=lambda phase, secs: print(f"  [{phase}: {secs:.0f}s]", file=sys.stderr, flush=True), answers=answers, on_demand_resolution=True,
            )  # fmt: skip
            began = perf_counter()
            l2_ = run_l2(
                graph, target, adapter=l1_.models.adapter, budget=l1_.budget, model=l1_.models.model, cache=cache, redact=redactions(result),
                labelled=bool(l1_.labels.labels) or not any(p.kind == "label_call" for p in l1_.pending), answers=answers, ask_roles=True,
            )  # fmt: skip
            return l1_, l2_, perf_counter() - began

        l1, l2, l2_seconds = one_pass(store)
        # D3 option A: calls that blocked a check are put to the model now (the agent's are answered between scans), then the scan runs once more.
        blocked = [p for p in l2.pending if p.kind in ("resolve_call", "role")]
        if blocked and l1.models.adapter is not None and l1.code_graph is not None:
            ctx = AgentContext(root=target, adapter=l1.models.adapter, budget=budget, model=l1.models.model, cache=cache, redact=redactions(result), answers=answers)
            if ask_for_blocked(l1.code_graph, ctx, blocked, answers) + ask_for_roles(l1.code_graph, ctx, blocked, answers):
                print(f"  [second pass: {len(blocked)} call(s) blocked a check; the model answered some]", file=sys.stderr, flush=True)
                store.close()
                (out_dir / "graph.db").unlink(missing_ok=True)  # a fresh graph: nothing from the first pass may linger
                store = SqliteGraphStore(out_dir / "graph.db")
                l1, l2, l2_seconds = one_pass(store)
        print(f"  [L2 checks: {l2_seconds:.0f}s]", file=sys.stderr, flush=True)
        # One definition of "in scope" (l0/scope.py): findings about the docs site or dev-only packages are kept, tagged, and counted apart.
        packages = {key: (list(p.lockfiles), p.dev) for key, p in l1.dependencies.items()}
        l0_kept, l0_hidden = split_scope(result.findings, packages)
        result = result.model_copy(update={"findings": [*l0_kept, *l0_hidden]})
        l2.findings, l2_hidden = split_scope(l2.findings, packages)
        l1.registry.findings, reg_hidden = split_scope(l1.registry.findings, packages)
        l1.mcp_scan.findings, mcp_hidden = split_scope(l1.mcp_scan.findings, packages)
        hidden = [*result.scoped_findings, *l2_hidden, *reg_hidden, *mcp_hidden]
        view: SecurityView = build_security_view(store)
        write_pending(out_dir, store, target, [*l1.pending, *l2.pending], redactions(result))
        # The overview page: facts gathered by code, wording written by the model (checked against the facts) or fixed.
        facts = build_facts(store, [*result.project_findings, *l1.registry.findings, *l1.mcp_scan.findings, *l2.findings], target.name or str(target))
        narration, wording = narrate(facts, l1.models.adapter, l1.budget, l1.models.model, cache)
        summary = page_summary(facts, narration, wording)
    finally:
        store.close()
        cache.close()
    print_summary(result)
    print_l1(l1)
    print_l2(l2)
    print(f"  L0 scanners took {l0_seconds:.0f}s")
    reg = l1.registry
    pending = [*l1.pending, *l2.pending]
    mcp = l1.mcp_scan
    l1_not_run = ([] if reg.ran else [f"package registry check ({reg.not_run_reason})"]) + (
        [f"mcp-scanner ({mcp.not_run_reason})"] if not mcp.ran and mcp.not_run_reason != NOTHING_TO_CHECK else [])
    crashed = l1.ledger.of(ANALYSIS_FAILED)  # our own analysis crashed on some functions or stages: the scan went on, but it is not complete
    if crashed:
        l1_not_run.append(f"analysis of {len(crashed)} function(s) or stage(s) (our code crashed on them; see the gap list)")
    verdict = combined_verdict(result, l2, [*reg.findings, *mcp.findings], l1_not_run, pending=len(pending), hidden=hidden)
    written = write_outputs(out_dir, target, verdict, result, l1, l2, view, l0_seconds=l0_seconds, l2_seconds=l2_seconds, summary=summary, hidden=hidden)
    record_run(out_dir, target, verdict.status, verdict.text, verdict.counts, cache_dir)
    print(f"\nSecurity view: {len(view.nodes)} nodes and {len(view.edges)} edges out of {view.graph_nodes:,} and {view.graph_edges:,} "
          f"in the repo map; see it with: vibesecure graph {out_dir}")  # fmt: skip
    print(format_verdict(verdict, [str(p) for p in written]))
    return exit_code(result.complete, len(result.project_findings), l2, len(reg.findings), reg.ran)


def scan_core(args: argparse.Namespace) -> int:
    """The new core scan (`scan --core`). Additive: nothing in `scan` changes."""
    from vibesecure.core.run import CORE_REPORT, print_core, run_core

    target, out_dir = args.path.resolve(), args.out.resolve()
    if not target.is_dir():
        print(f"error: {target} is not a directory", file=sys.stderr)
        return EXIT_USAGE
    if out_dir == target or target in out_dir.parents:
        print("error: the output directory must be outside the scanned repo", file=sys.stderr)
        return EXIT_USAGE
    cache_dir = default_cache_dir()
    cap = float(clean({"scan_cap_usd": args.max_cost})["scan_cap_usd"] if args.max_cost is not None else load_settings(cache_dir)["scan_cap_usd"])
    result = run_core(target, out_dir, cache_dir, use_model=not args.no_model, typescript_server=not args.no_typescript_server,
                      with_scanners=args.with_scanners, max_cost_usd=cap)
    print_core(result, out_dir / CORE_REPORT)
    return EXIT_FINDINGS if result.surviving() else EXIT_CLEAN


def _scanned_name(out_dir: Path) -> str:
    """The name of the scanned folder, from report.json when there is one."""
    try:
        target = json.loads((out_dir / REPORT_FILE).read_text(encoding="utf-8"))["target"]
        return Path(str(target)).name or str(target)
    except (OSError, ValueError, KeyError):
        return out_dir.resolve().name


def show_graph(out_dir: Path, node: str | None = None, paths: bool = False, kind: str | None = None, as_json: bool = False,
               html: bool = False, open_page: bool = False) -> int:
    """The security view of a finished scan, read from its graph.db (nothing is scanned again)."""
    db = out_dir.resolve() / GRAPH_FILE
    if not db.is_file():
        print(f"error: no scan found in {out_dir} (no {GRAPH_FILE}); run `vibesecure scan <repo> --out {out_dir}` first", file=sys.stderr)
        return EXIT_USAGE
    store = SqliteGraphStore(db)
    try:
        view = build_security_view(store)
    finally:
        store.close()
    if html or open_page:
        saved = out_dir.resolve() / SUMMARY_FILE
        try:
            summary = json.loads(saved.read_text(encoding="utf-8")) if saved.is_file() else None
        except (OSError, ValueError):
            summary = None  # a damaged file: the page uses fixed wording
        page = write_html(out_dir.resolve() / HTML_FILE, build_atom_graph(view), _scanned_name(out_dir), summary)
        print(f"Graph page: {page}")
        if open_page:
            webbrowser.open(page.as_uri())
    elif as_json:
        print(view.model_dump_json(indent=2))
    elif node:
        print(format_node(view, node))
    elif paths:
        print(format_paths(view))
    else:
        print(format_view(view, kind))
    return EXIT_CLEAN


def review(args: argparse.Namespace) -> int:
    try:
        if args.review_command == "next":
            print(json.dumps(next_items(args.out, args.kind, args.limit), indent=1))
        elif args.review_command == "verdict":
            print(json.dumps(review_verdict(args.out), indent=1))
        elif args.review_command == "chat":
            if args.reply:
                cid, text = args.reply
                chats.reply(args.out, cid, Path(text[1:]).read_text(encoding="utf-8") if text.startswith("@") else text, "agent")
                print("answer recorded")
            else:
                item = chats.wait_open(args.out, min(max(args.wait, 0), 50)) if args.wait else chats.next_open(args.out)
                print(json.dumps(item and {**item, "scan_folder": str(args.out), "overview": chat_context.overview(args.out), "user_notes": memory.notes_text()}, indent=1))
        else:
            text = Path(args.answer[1:]).read_text(encoding="utf-8") if args.answer.startswith("@") else args.answer
            print(record_answer(args.out, args.id, json.loads(text)))
    except (OSError, ValueError, AnswerRejected) as exc:  # (ChatError is a ValueError) a missing queue,bad JSON, an unknown id or an answer of the wrong shape
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibesecure")
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="scan a repository (read-only)")
    scan_parser.add_argument("path", type=Path)
    scan_parser.add_argument("--out", type=Path, default=default_cache_dir() / "scans")
    scan_parser.add_argument("--max-cost", type=float, default=None, help="model spend cap in USD for this scan (default: the saved Settings value, else 2.00; at most 10.00)")
    scan_parser.add_argument("--core", action="store_true", help="the core scan: map-lite, slice selection, reader, trust gate, refuter (new, additive; the full scan stays the default)")
    scan_parser.add_argument("--with-scanners", action="store_true", help="with --core: also run the third-party scanners (Opengrep, Bandit, OSV, Grype, Trivy, zizmor, actionlint) as a side layer; Gitleaks always runs")
    scan_parser.add_argument("--no-model",action="store_true", help="never call a model (deterministic mapping only)")
    scan_parser.add_argument("--no-typescript-server", action="store_true", help="do not download or run the TypeScript language server (TS/JS names and imports only)")
    scan_parser.add_argument("--no-mcp-scanner", action="store_true", help="do not install or run Cisco mcp-scanner on tool descriptions (static mode, offline)")
    scan_parser.add_argument("--no-sql-parser", action="store_true", help="do not download or run the SQL parser (migrations and row-level security are not read)")
    graph_parser = sub.add_parser("graph", help="show the security view of a finished scan (routes, inputs, agents, risky calls, findings)")
    graph_parser.add_argument("out", type=Path, nargs="?", default=default_cache_dir() / "scans", help="the scan's output directory")
    graph_parser.add_argument("--node", help="show one node in full: its id or part of its label")
    graph_parser.add_argument("--paths", action="store_true", help="show only the path of each finding")
    graph_parser.add_argument("--kind", choices=KINDS, help="show only one section")
    graph_parser.add_argument("--json", action="store_true", help="print the view as JSON")
    graph_parser.add_argument("--html", action="store_true", help="write graph.html (the interactive graph) into the scan directory")
    graph_parser.add_argument("--open", action="store_true", dest="open_page", help="write graph.html and open it in the browser")
    review_parser = sub.add_parser("review", help="hand the scan's open questions to your coding agent, and take its answers back")
    review_sub = review_parser.add_subparsers(dest="review_command", required=True)
    next_parser = review_sub.add_parser("next", help="show the next unanswered items, with the code and the answer schema (JSON)")
    next_parser.add_argument("out", type=Path, nargs="?", default=default_cache_dir() / "scans")
    next_parser.add_argument("--kind", choices=list(SCHEMAS))
    next_parser.add_argument("--limit", type=int, default=5)
    answer_parser = review_sub.add_parser("answer", help="record an answer for one item; it takes effect on the next scan")
    answer_parser.add_argument("id", help="the item id, from `review next`")
    answer_parser.add_argument("answer", help="the answer as a JSON object, or @file to read it from a file")
    answer_parser.add_argument("--out", type=Path, default=default_cache_dir() / "scans")
    chat_parser = review_sub.add_parser("chat", help="questions people asked in the VibeSecure app: show the next one, or answer it")
    chat_parser.add_argument("--out", type=Path, default=default_cache_dir() / "scans")
    chat_parser.add_argument("--wait", type=int, default=0, metavar="SECONDS", help="wait up to this long (at most 50) for a question instead of returning at once; call it again after each reply")
    chat_parser.add_argument("--reply", nargs=2, metavar=("CONVERSATION_ID", "ANSWER"), help="answer the open question in a conversation (plain text, or @file)")
    verdict_parser = review_sub.add_parser("verdict",help="where the review stands (JSON)")
    verdict_parser.add_argument("out", type=Path, nargs="?", default=default_cache_dir() / "scans")
    app_parser = sub.add_parser("app", help="open the local app: the reports of your finished scans (listens on this machine only)")
    app_parser.add_argument("--port", type=int, default=0, help="port to listen on (default: any free port)")
    app_parser.add_argument("--no-open", action="store_true", help="print the address but do not open the browser")
    mcp_parser = sub.add_parser("mcp", help="serve the review queue to your coding agent over stdio (no network)")
    mcp_parser.add_argument("--out", type=Path, default=default_cache_dir() / "scans", help="the scan's output directory")
    args = parser.parse_args(argv)
    if args.command == "mcp":
        from vibesecure.cli.mcp_server import serve  # imported here: the server's dependencies load only when it is used

        return serve(args.out)
    if args.command == "app":
        from vibesecure.cli.app_server import serve as serve_app  # imported here: the server loads only when it is used

        return serve_app(args.port, open_browser=not args.no_open)
    if args.command == "review":
        return review(args)
    if args.command == "graph":
        return show_graph(args.out, node=args.node, paths=args.paths, kind=args.kind, as_json=args.json, html=args.html, open_page=args.open_page)
    if args.core:
        return scan_core(args)
    return scan(
        args.path, args.out, use_model=not args.no_model,
        typescript_server=not args.no_typescript_server, sql_parser=not args.no_sql_parser, mcp_descriptions=not args.no_mcp_scanner,
        max_cost_usd=args.max_cost,
    )  # fmt: skip


if __name__ == "__main__":
    raise SystemExit(main())
