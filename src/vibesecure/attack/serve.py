"""Host the red team MCP server over stdio. Claude Code launches this as `vibesecure attack serve` (runner._serve_command); it is the only
writer of the ledger. In manual mode the gate's approver waits on disk for the person's decision; in auto mode it passes
actions through. When Claude Code disconnects, any app we started in the background is stopped.
"""

from __future__ import annotations

from pathlib import Path

from vibesecure.attack.actions import Actions
from vibesecure.attack.approve import DiskApprover
from vibesecure.attack.browser import BrowserDriver
from vibesecure.attack.gate import Gate
from vibesecure.attack.ledger import Ledger
from vibesecure.schema.attack import AttackMode


def serve(out_dir: Path, workdir: Path, map_dir: Path | None = None) -> int:
    from vibesecure.cli.attack_server import build_server

    out_dir = out_dir.resolve()
    ledger = Ledger.load(out_dir)
    approver = DiskApprover(out_dir) if ledger.run.mode is AttackMode.MANUAL else None
    gate = Gate(ledger, ledger.run.mode, approver=approver)
    actions = Actions(gate, workdir.resolve())
    browser = BrowserDriver(gate)  # shares the gate, so browser steps are approved and logged the same way
    server = build_server(actions, ledger, map_dir=map_dir.resolve() if map_dir else None, browser=browser, workdir=workdir.resolve())
    try:
        server.run("stdio")
    finally:
        browser.close()  # stop the browser
        actions.close()  # stop the app we started, if any
    return 0
