"""`python -m vibesecure`: the same CLI as the `vibesecure` command (the app runs its jobs this way)."""

from vibesecure.cli.main import main

raise SystemExit(main())
