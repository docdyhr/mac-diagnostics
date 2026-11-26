# AGENTS.md

## Project

`mac-diagnostics` — a set of macOS diagnostic bash scripts, plus a FastMCP
server (`mac-diagnostics-mcp`) that exposes them as MCP tools for AI agents.

## Commands

Activate the venv first — the repo has its own `.venv`:

```bash
source .venv/bin/activate
```

| Task | Command |
|---|---|
| Tests | `pytest` |
| Lint | `ruff check mac_diagnostics_mcp/ tests/` |
| Format check | `ruff format --check mac_diagnostics_mcp/ tests/` |
| Shell syntax | `bash -n mac_diagnostics_mcp/scripts/*.sh` |
| Shell lint | `shellcheck --shell=bash mac_diagnostics_mcp/scripts/*.sh` |
| Run the MCP server | `mac-diagnostics-mcp` (console script) or `python -m mac_diagnostics_mcp.server` |

CI (`.github/workflows/ci.yml`) runs lint + shellcheck on ubuntu, and pytest
plus a live script smoke test on macOS. Pre-commit hooks are configured in
`.pre-commit-config.yaml`.

## Releasing

1. Bump `version` in `pyproject.toml`, rename CHANGELOG `[Unreleased]` to
   the new version + date, update `docs/PRD.md` rows, then release-branch →
   commit → ff-merge to `main`.
2. `git tag -a vX.Y.Z -m "..."` and push `main` + tag.
3. `gh release create vX.Y.Z --notes ...` — publishing the release fires
   `.github/workflows/publish.yml`, which builds and uploads to PyPI via
   OIDC **trusted publishing** (no API tokens; the pending publisher is
   registered for `docdyhr/mac-diagnostics` + `publish.yml`, project name
   `mac-diagnostics-mcp`, no environment). `gh workflow run publish.yml`
   re-runs the same upload manually.

## Architecture

Two layers, deliberately thin:

- `mac_diagnostics_mcp/scripts/*.sh` — the actual diagnostics, backed by
  shared helpers in `lib-common.sh` (report header/footer, portable
  `run_with_timeout`, concurrent `run` / `collect_jobs`, temp-dir cleanup,
  fixture test hook), `lib-findings.sh`, and `lib-assess.sh`. Each script is
  standalone, takes `--stdout` plus optional flags, and prints a plain-text
  report. These do all the real work and can be run directly without Python.
- `mac_diagnostics_mcp/runner.py` — `run_diagnostic(script_name, **kwargs)`
  shells out to a script in a new process session (`LC_ALL=C`, fallback GUI
  `PATH`), converting kwargs to CLI flags and dropping `None`/`False`.
  `run_diagnostic_structured(...)` wraps that into the `DiagnosticResult`
  dict the MCP tools return (`include_report=False` omits prose when only
  findings are needed).
- `mac_diagnostics_mcp/server.py` — one `@mcp.tool()` function per script,
  plus `@mcp.prompt()` workflow prompts. Each tool is a docstring plus a
  single `run_diagnostic_structured(...)` call; the docstring is what the
  MCP client sees, so keep it accurate and useful.

### The findings contract

Every report ends with a `Machine-readable findings` section of lines like
`FINDING:WARN:disk: boot volume / is 92% full`, emitted via `emit_findings()`
and `finding()` in `mac_diagnostics_mcp/scripts/lib-findings.sh`. A finding
may carry an escalation hint — `finding --suggest "investigate_disk(verbose=true)" WARN
disk "..."` — appended to the line as `[suggest: ...]` and lifted into a
`suggestion` key on the structured finding; hints name the recommended
follow-up MCP tool and are validated against the tool registry in
`tests/test_server.py`. `runner.extract_findings()`
lifts them into the structured tool result (`status` / `findings` /
`report`). When adding checks to a script, also add findings for anything
actionable — agents read findings first and the prose report only for
detail. Severity: `INFO` observation, `WARN` worth attention, `CRIT` act now.
`finish_report()` in `lib-common.sh` collects `emit_findings "$REPORT"` into a
variable and appends afterwards (shellcheck SC2094: never read and append the
same file in one block).

### Conditional-depth checks

Scripts with expensive checks (`log show` — currently sleep, crashes, and
cpu-memory) gate them behind cheap triggers computed from live commands
(`pmset -g assertions`, `memory_pressure`, crash-report file counts), plus a
`--deep` flag that forces everything. Skipped checks are recorded via
`skip_check()` / `print_skipped_checks()` in `lib-findings.sh` and appear in
the report as `SKIPPED: <check> (no trigger; use --deep to force)` — skipping
is never silent, and an INFO finding states how many checks were skipped. The
MCP tools expose this as `deep: bool = False`. When adding an expensive check
to a script, gate it the same way; keep triggers cheap (sub-second) and
compute them before launching jobs.

### Things to know

- **Bounded output and runtime are load-bearing.** `runner.py` caps scripts
  at `SCRIPT_TIMEOUT_SECS = 90` (`MUTATION_TIMEOUT_SECS = 150` for
  `update_node_packages(apply=True)`) and output at
  `MAX_OUTPUT_BYTES = 500_000`. Both exist to stay under the MCP client's
  ~240s call timeout — a hung script otherwise hangs the whole agent session.
  On timeout or truncation the runner kills the process group, returns the
  partial report with `status="incomplete"` (unless a `WARN`/`CRIT` finding
  was already captured), and skips recording an incomplete baseline.
- **Baselines live in `state.py`, never in scripts.** Every complete
  structured run appends its findings to
  `~/.local/state/mac-diagnostics/<script>.jsonl` (XDG; override with
  `MAC_DIAG_STATE_DIR`). `compare_last=True` on a tool diffs against the
  previous run with identical params and adds `delta`. Finding identity masks
  MAC addresses and numbers across severities ("90% full" WARN → "96% full"
  CRIT pairs as `changed` with `severity_change`, not new+resolved). State I/O
  must never break a run — degrade gracefully (`delta.error`).
- **Tool annotations are load-bearing.** Every tool except
  `update_node_packages` is annotated `readOnlyHint=True` so clients can
  auto-approve it. `update_node_packages(apply=True)` mutates the system and
  is additionally gated behind the `MAC_DIAG_ALLOW_MUTATIONS=1` env var at
  runtime — keep both guards when touching that tool.
- **Report folders: Desktop for humans, ephemeral temp dir for agents.** In
  `--stdout` mode scripts write to a `mktemp -d` dir that `lib-common.sh`
  cleans up on exit; without it they write a timestamped folder on
  `~/Desktop` (including human `Suggested interpretation` prose). `--out`
  always wins and is never auto-deleted.
- **Package name is `mac_diagnostics_mcp`, not `mcp`.** The old `mcp/`
  package shadowed the official `mcp` SDK whenever the repo root was on
  `sys.path`. Scripts ship inside the wheel as package data
  (`[tool.setuptools.package-data]`) so `uvx mac-diagnostics-mcp` works
  without a checkout.
- **Adding a tool** means: write `mac_diagnostics_mcp/scripts/mac-<thing>.sh`
  (source `lib-findings.sh` + `lib-common.sh`, define `emit_findings`, support
  `--stdout`), add a `@mcp.tool()` wrapper in `server.py` with the right
  annotations, and update the tool table in `README.md`.
- Tests cover `runner.py`/`state.py` (`tests/test_runner.py`), the server
  interface (`tests/test_server.py`), and fixture-driven script findings +
  `lib-assess.sh` (`tests/test_scripts_findings.py`), alongside `bash -n`,
  shellcheck, and the CI smoke job.
