# Fixture: dependency tree

Two components with lockfiles, for dependency facts (direct, dev-only, pulled in by) and components:
- `web/`: an npm app. `express` (prod) pulls in `debug`, which pulls in `ms`; `jest-mock` (dev) also pulls in `ms`.
- `api/`: a Poetry app. `requests` pulls in `urllib3` and `idna`.
The lockfiles are hand-written and only need to parse; nothing here is installed or run.
