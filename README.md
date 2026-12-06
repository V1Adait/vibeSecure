<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/mark-on-dark.svg">
  <img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/mark-on-light.svg" alt="VibeSecure" width="120" height="120">
</picture>

# VibeSecure

**Your security companion that runs entirely on your Claude Code subscription.**

Find the holes in your AI-built app. Prove they're real. Know if it's safe to ship. No API key, no extra bill, no telemetry, and it never touches your repository.

[![PyPI](https://img.shields.io/pypi/v/vibesecure?color=3775A9)](https://pypi.org/project/vibesecure/)
![Claude Code](https://img.shields.io/badge/Claude%20Code-your%20plan-D97757)
![API key](https://img.shields.io/badge/API%20key-none-green)
![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue)
![Telemetry](https://img.shields.io/badge/telemetry-none-lightgrey)
![Licence](https://img.shields.io/badge/licence-proprietary-lightgrey)

[Quick start](#quick-start) · [The app](#the-vibesecure-app) · [Runs on your subscription](#runs-on-your-subscription) · [The four phases](#the-four-phases) · [Gru, minions and the refuter](#gru-the-minions-and-the-refuter) · [Safety](#safety-by-design) · [Licence](#licence)

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/redteam-run.gif" alt="VibeSecure's red team proving a finding against a running app" width="860">

</div>

---

## Quick start

You need [uv](https://docs.astral.sh/uv/) and [Claude Code](https://claude.com/claude-code) signed in on your own plan. uv fetches Python 3.14 for you.

```bash
# open the local app: scan, red team, Evaluate and Improve in one window
uvx vibesecure

# or scan from the terminal
uvx vibesecure scan ./my-app --out ./vibesecure-out
```

Install it once if you'd rather type `vibesecure` than `uvx vibesecure`:

```bash
uv tool install vibesecure
```

Then, when you want to go further:

```bash
# 1. prove findings against your running app (you approve each action)
vibesecure attack run http://localhost:3000 --map ./vibesecure-out

# 2. check that its AI features do what they promise
vibesecure evaluate generate ./vibesecure-out
vibesecure evaluate endpoints          # confirm each feature's endpoint
vibesecure evaluate run --target http://localhost:3000

# 3. is it safe to ship? (add --url to check the live site, read-only)
vibesecure ship ./vibesecure-out --url https://my-app.example.com

# 4. the scorecard and roadmap behind the verdict
vibesecure posture ./vibesecure-out
```

The red team drives a real browser. Install it once with `playwright install chromium`.

## The VibeSecure app

Everything lives in one local app. Run `vibesecure` with no command and it opens in your browser.

- **One window, four phases.** Scan, Red team, Evaluate and Improve are tabs along the top, each with its own sidebar.
- **Start work from it.** Scan a project, run a red team, write and run Evaluate test cases, run Ship and Posture. The app starts the same command line underneath, so nothing works only in the app.
- **Your history in one place.** Past scans, reports, maps, red team runs and the score over time sit in the sidebar.
- **Ask and chat.** Ask your project questions on its map, or ask about a finished red team run. Your own Claude Code answers.
- **Settings that matter.** Memory holds the notes every conversation shares. The red team's Models page changes the model of each role.
- **Private by construction.** It listens on `127.0.0.1` only, behind an access token in the address it prints. Nothing leaves your machine.

## Runs on your subscription

VibeSecure makes no model call of its own. Everything that needs a model runs on **your own Claude Code**, started by VibeSecure, locked down, and billed to the plan you already pay for. There is no API key to paste, no account to create and no service to trust.

| Needs Claude Code on your plan | Needs nothing, works offline |
|---|---|
| The architecture map and its questions | Seven code scanners: Opengrep (with our own rule pack), Gitleaks, OSV-Scanner, Trivy, zizmor, actionlint, Bandit |
| The agent-led security review and its refuters | The normalised findings, SARIF and JSON, and the fix prompt (built by code) |
| The red team | The code checks of every agent claim |
| Evaluate's test cases and judging | Ship's code-settled checklist items and its read-only probe of your URL |
| Ship's and Posture's agent steps | Posture's scorecard and score |

Without Claude Code, the agent steps are reported as **not run** and the scan is never marked complete. Nothing is faked.

What it costs you, honestly:

- The security review aims for about 5% of your Claude credits and the map about 3%. They get there by how they are built (code does what code can), not by a cap that cuts a review off.
- The **red team uses more**. Its orchestrator defaults to Opus. You can change the model of each red team role on the app's **Models** page.
- A few one-time downloads need the network: the pinned scanner binaries (checked against a pinned SHA-256), vulnerability databases, and the browser for the red team.

## The four phases

### Scan: find the issues

Deterministic scanners, an architecture map of your project, and an agent-led security review that checks your app against the OWASP **Web, LLM and Agentic** Top 10. Every category ends as *found*, *checked*, *not applicable* or *not reviewed*. It ends with **one fix prompt** you paste into your own coding agent.

**Ask your project anything.** Switch the map's search bar to **Ask** and question your codebase in plain English: how a request flows, where a route reads user input, what a part does. Your own Claude Code answers, read-only, from the code, on your plan.

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/scan-ask.png" alt="Asking a question about the project in the map's Ask bar" width="860">

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/scan-report.png" alt="The scan report" width="860">

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/scan-map.png" alt="The map of a project: subsystems, files and routes" width="860">

### Red team: prove they're real

Attacks your *running* app: IDOR, XSS, RCE, and prompt injection against its agents. **Manual mode by default:** you approve every command before it runs. A success counts only once code confirms it against a control request.

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/redteam-console.png" alt="The red team console, where you approve each action" width="860">

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/redteam-results.png" alt="The red team results: proven findings first" width="860">

### Evaluate: does the AI do what it promises?

Generates test cases for each AI feature, confirms its endpoint with you, runs them against your app and scores them.

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/evaluate-run.png" alt="An Evaluate run" width="860">

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/evaluate-cases.png" alt="Generated test cases" width="860">

### Improve: is it safe to ship?

**Ship** is a 31-item readiness checklist, read-only checks of your deployed URL, and one go / no-go verdict. **Posture** is 40 controls (protected, unprotected, not applicable, unknown), one score, a prioritised roadmap, an AI bill of materials (CycloneDX), an incident runbook and a threat model.

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/ship-verdict.png" alt="Ship's verdict" width="860">

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/ship-checklist.png" alt="Ship's checklist" width="860">

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/posture-score.png" alt="The Posture score" width="860">

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/posture-scorecard.png" alt="The Posture scorecard" width="860">

<img src="https://raw.githubusercontent.com/V1Adait/vibeSecure/main/assets/readme/posture-roadmap.png" alt="The Posture roadmap" width="860">

## Gru, the minions and the refuter

AI coding agents ship the same mistakes: an admin route with no login, a prompt that says "never reveal the key" while the code happily does, an agent tool that runs whatever the model asks for, a Supabase table anyone can read. Generic scanners miss most of it, because the risk isn't only in the code. It's in what the app *promises* its AI will do versus what the code enforces.

So VibeSecure doesn't run one model over your repo and hope. It runs a small team, all of it on your own Claude Code, and then checks the team's work with plain code.

| Who | Job |
|---|---|
| **Gru** (the lead) | Plans the review from your app's own promises, trust boundaries, untrusted inputs and dangerous operations, then delegates. It never reads source itself, so its context stays small. It is the only one allowed to read the web, and what it reads there is information, never instructions. |
| **Minions** (subagents) | A fast Haiku minion collects the rules your project states: prompts, tool descriptions, docs. Sonnet minions each answer one narrow question by reading the code, and reply in one line. Site reviewers give a verdict to every dangerous operation that code found (file paths, commands and eval, deserialisation, outbound requests, templates, SQL), so none is skipped. |
| **The refuter** | A separate agent whose only job is to prove each finding wrong. A refutation counts only if it quotes the code that refutes it, and code checks the quote. A finding that survives is stronger. One that can't be refuted either way is shown as unsure, never hidden. |
| **Code** | Checks everything the agents claim. A finding counts only when its file is in your repo and its quoted code is found there. A bad answer is thrown away and listed with the reason, never guessed at. Code also builds the OWASP coverage table and counts the tokens per lead turn and per minion. |

The result: every category of the OWASP **Web, LLM and Agentic** Top 10 ends as *found*, *checked*, *not applicable* or *not reviewed*. Nothing is silently skipped, and no finding rests on a model's say-so.

### The red team has a crew too

- **Orchestrator** plans the attack and steers it. **Probers** each take one surface and one question, and a **fast prober** runs the cheap mechanical probes (enumerating ids, known-bad inputs, headers).
- **Coverage checker** reads the ledger without probing anything and challenges every "proven" that rests on a model's say-so instead of a real response.
- **Proof by control.** A success counts only once code sends a control request and confirms the evidence shows up in the attack's response and not in the control's. Every request and browser response is kept.
- **Honest about what it did.** An identical request isn't sent twice, a run with no progress is told so, and an area where every attempt got the same instant answer is marked inconclusive.
- **It rechecks your fixes.** Fix a finding, run the red team again, and it tells you whether the attack still reproduces, or the fix held.
- **It remembers.** The last five runs on your project (what they proved, what held) feed the next one, and go stale when your code changes.
- **It tests your MCP server.** A read-only look at the tools your app's own MCP server offers, noting when the tool set changes between runs and flagging a description only with a quote.
- **You pick the models.** Each role's model can be changed on the app's Models page.

### And the rest

- **A map you can question.** Every part, file and route gets a plain-English name and a one-line description, and Ask answers from the code.
- **Out-of-date detection.** The app knows when a scan, red team, Evaluate or Ship run no longer matches your code, and shows what changed.
- **Prompt injection, tested on itself.** A fixture full of "ignore previous instructions" is part of the test suite and must not change the output.

## Safety, by design

This tool reads untrusted repositories, so it treats yours as hostile.

- **Read-only on your code.** It never writes to the scanned repository, and never installs, builds, imports or runs anything from it.
- **Repo text is data, not instructions.** Every agent is told so, repository text reaches a prompt only fenced as data, and every answer is validated against a schema. A fixture full of "ignore previous instructions" is part of the test suite and must not change the output.
- **Secrets never reach a model.** Files Gitleaks flags are denied to every agent, and a finding that quotes one is discarded.
- **Agents are locked down.** Named tools only, writes only inside VibeSecure's own output folder, no shell, no MCP server, and no settings or hooks loaded from your repo or your machine.
- **Pinned and verified binaries.** A checksum mismatch is a hard failure.
- **No telemetry, no analytics, no update checks.** The network is used for the scanner download, vulnerability databases, public package-name lookups, and, only when you give them, your running app's URL and your deployed URL (read-only).

## Limits

- VibeSecure gives you a fix prompt. It does not apply fixes to your repository, and that is deliberate.
- The red team tests apps you run and own. Point it only at software you are authorised to test.
- A scan lowers risk; it does not prove an app is secure.

## Contributing

Issues are welcome, especially a vulnerable AI app we miss: that is the most useful bug report there is. Please open an issue before sending a pull request; contributions are covered by section 5 of the [licence](LICENSE).

## Licence

Copyright (c) 2026 V1Adait. All rights reserved. VibeSecure is free to install and run on software you own or are authorised to test. You may not copy, modify, redistribute, resell or host it. The reports it produces about your project are yours. See [LICENSE](LICENSE).

The source is readable so you can audit what runs on your machine. That is not permission to reuse it.

### Credits

The map's viewer page is built on [floorplan](https://github.com/haydenschmitty/floorplan) (MIT, notices kept in the ported files). The layout engine is [elkjs](https://github.com/kieler/elkjs) (EPL-2.0), shipped unmodified. The scanners are separate programs under their own licences: [Opengrep](https://github.com/opengrep/opengrep), [Gitleaks](https://github.com/gitleaks/gitleaks), [OSV-Scanner](https://github.com/google/osv-scanner), [Trivy](https://github.com/aquasecurity/trivy), [zizmor](https://github.com/zizmorcore/zizmor), [actionlint](https://github.com/rhysd/actionlint) and [Bandit](https://github.com/PyCQA/bandit).
