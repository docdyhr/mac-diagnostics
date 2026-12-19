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
  fixture test hook), `lib-findings.sh`, and `lib-assess.sh`. Network and
  backup raw-command normalization lives in `lib-network.sh` and
  `lib-backup.sh`, shared by live jobs and raw-output fixtures. Each script is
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
`FINDING:WARN:disk: boot data volume is 92% full`, emitted via `emit_findings()`
and `finding()` in `mac_diagnostics_mcp/scripts/lib-findings.sh`. A finding
may carry an escalation hint — `finding --suggest "investigate_disk(verbose=true)" WARN
disk "..."` — appended to the line as `[suggest: ...]` and lifted into a
`suggestion` key on the structured finding; hints name the recommended
follow-up MCP tool and are validated against the tool registry in
`tests/test_server.py`. `runner.extract_findings()`
lifts them into the structured tool result (`status` / `findings` / `checks` /
`coverage` / `report`). When adding checks to a script, also add findings for anything
actionable — agents read findings first and the prose report only for
detail. Severity: `INFO` observation, `WARN` worth attention, `CRIT` act now.
`finish_report()` in `lib-common.sh` collects `emit_findings` into a variable
and appends afterwards (shellcheck SC2094: never read and append the same file
in one block).

**Findings never see command text.** `run()` / `append_job_section()` echo
each command into the report with every line prefixed `$ ` (`echo_command`),
and `findings_view` drops those lines before `emit_findings` runs — in real
runs and in the fixture hook alike. Without that, a fallback inside a command
(`|| echo 'node not found on PATH'`) matched itself and fired on every run.
Emit a normalized `KEY: value` marker and anchor the grep (`^NODE_FOUND: no`)
rather than matching prose; `tests/test_review_regressions.py` feeds every
script its own source as `$ ` lines and requires identical findings.

**Per-check coverage is separate from health.** `run()` in `lib-common.sh`
emits `CHECK:OK:<name>` when a collection command exits zero and
`CHECK:UNKNOWN:<name>: command exited N` on failure/timeout;
`print_skipped_checks()` emits `CHECK:SKIPPED`. Use `check_result` for manual
or semantic checks (`ISSUE` is available when a check detects a problem).
`runner.extract_checks()` lifts these into `checks` and `coverage` in every
structured result. `ok` means collection ran, not that the domain is healthy;
findings still carry severity. A CHECK-aware run with no usable `ok`/`issue`
checks is `incomplete` unless WARN/CRIT takes precedence and is not recorded
as a baseline; mixed usable/unknown checks keep normal severity. Reports with
no CHECK lines retain legacy behavior. CI validates CHECK grammar alongside
FINDING grammar.

Shared emitters in `lib-findings.sh` replace per-script copies:
`emit_memory_findings`, `emit_thermal_findings`, `emit_persistence_findings`,
`emit_sysext_findings`, `emit_xprotect_findings` (each takes the report and an optional suggest hint). Text from plists or
other attacker-controllable sources goes through `sanitize_finding_text`
before it lands in a finding, and findings never contain a pasteable `sudo`
command.

### Conditional-depth checks

Scripts with expensive checks (`log show` — currently sleep, crashes,
cpu-memory, and backup) gate them behind cheap triggers computed from live commands
(`pmset -g assertions`, `memory_pressure`, crash-report file counts, and
Time Machine destination/latest-backup state), plus a
`--deep` flag that forces everything. Skipped checks are recorded via
`skip_check()` / `print_skipped_checks()` in `lib-findings.sh` and appear in
the report as `SKIPPED: <check> (no trigger; use --deep to force)` — skipping
is never silent, and an INFO finding states how many checks were skipped. The
MCP tools expose this as `deep: bool = False`. When adding an expensive check
to a script, gate it the same way; keep triggers cheap (sub-second) and
compute them before launching jobs.

### Shared helpers in `lib-common.sh`

- `boot_data_volume` / `boot_disk_pct` — APFS `/` is the sealed system
  snapshot (~10% full); disk-full checks must read `/System/Volumes/Data`.
- `set_log_time_args SINCE [UNTIL]` — builds `LOG_TIME_ARGS`; `log show
  --last` only takes relative windows, so timestamps go through `--start`.
  `normalize_timestamp` / `window_start_timestamp` give comparable
  `YYYY-MM-DD HH:MM:SS` bounds.
- `THERMAL_STATE_CMD` — one-shot thermal snapshot (`pmset -g therm` plus the
  thermal-pressure level for Apple Silicon). Never use `pmset -g thermlog`:
  it streams until killed.
- `XPROTECT_VERSIONS_CMD` — the active XProtect copy (`xprotect version`,
  `/var/protected`, what XProtect scans with on macOS 15+) and the legacy
  `/Library/Apple` bundle Software Update fills, as `XPROTECT_ACTIVE_VERSION`
  / `XPROTECT_LEGACY_VERSION`. Never report the legacy version alone: it
  reads as current while XProtect scans with an older active copy.
- `KEEP_AWAKE_PS_CMD` / `NON_APPLE_LAUNCHCTL_CMD` — process listings print
  `comm` only, never argv (command lines carry tokens). The static scan rejects
  `command`, `args`, `aux`, `-ef`, and `pgrep -l` forms; a live test verifies
  that a secret extra process argument never appears in `comm` output.
- These are strings for `run ... bash -c "$VAR"`: `run` executes an external
  command, so shell functions are not visible inside it — compute values with
  functions first and pass them in.
- `parse_sysext_list` / `sysext_markers` / `uptime_days` — `systemextensionsctl
  list` as `SYSEXT_ITEM|PENDING|DUP` markers plus `UPTIME_DAYS`, for
  `emit_sysext_findings`. Shell functions: call them directly, write the
  result to a file under `$JOBS_DIR`, and add it with `append_job_section`.

### Things to know

- **Bounded output and runtime are load-bearing.** `runner.py` caps scripts
  at `SCRIPT_TIMEOUT_SECS = 90` (`MUTATION_TIMEOUT_SECS = 150` for
  `update_node_packages(apply=True)`) and output at
  `MAX_OUTPUT_BYTES = 500_000`. Both exist to stay under the MCP client's
  ~240s call timeout — a hung script otherwise hangs the whole agent session.
  On timeout or truncation the runner kills the process group, returns the
  partial report with `status="incomplete"` (unless a `WARN`/`CRIT` finding
  was already captured), and skips recording an incomplete baseline. A
  script that exits non-zero likewise returns its partial report with
  `status="error"` and `failed=True` instead of raising.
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
  runtime, both in `server.py` and in `mac-node-update.sh` itself — keep all
  three guards when touching that tool. An apply run shares one 135s budget
  (`step_timeout`); a step that does not fit is skipped and reported.
- **Open-world tools** (`quick_health_check`, `investigate_network`,
  `investigate_mail`, `check_software_updates`, `inspect_node_packages`,
  `update_node_packages`)
  carry `openWorldHint=True` — keep the hint true for any tool that contacts
  outside hosts.
- **Network connectivity is layered.** `mac-network.sh` classifies default
  interface/link/IP, ICMP, TCP 443, and HTTPS independently. ICMP loss alone
  is never a general outage; successful HTTPS overrides ping-only CRIT, curl
  failures are explicit, and connectivity CRIT requires corroborating ICMP +
  TCP + HTTPS failure. Keep the ping/HTTPS/TCP fixture matrix conservative:
  inconclusive combinations are WARN with the missing evidence named. Quick
  health uses the same ICMP-only WARN wording for its single ping probe. Raw
  ping/HTTPS/TCP/interface output is normalized by `lib-network.sh`;
  `tests/test_raw_fixtures.py` feeds anonymized raw fixtures through those same
  functions and then `emit_findings`. Empty, denied, localized, malformed, and
  timed-out ping output stays unknown rather than becoming packet loss.
- **Backup findings are method-specific.** Missing Time Machine configuration
  means Time Machine cannot run, never that all data is unprotected. Detected
  third-party products are installation evidence only. `latestbackup` supplies
  age, not restoreability. Bounded `test` / `df -kP` probes assess only the
  currently mounted destination and its free space; no mount or server login is
  attempted, and an unmounted destination never proves server unreachability.
  Restoreability stays `not_assessed`. Unreadable destination/snapshot state is
  `unknown`, never `none`. Raw `tmutil`, `df`, and backupd-log output goes
  through `lib-backup.sh`; empty successful `latestbackup` output alone means
  no completed backup, while denial/malformed output is unknown. A path with an
  invalid timestamp yields unknown age and a WARN. The 24-hour backupd
  failure-event scan is capped at 256 KiB, returns counts/state only, and runs
  for stale/unknown evidence or `deep=true`; otherwise it emits `CHECK:SKIPPED`.
- **Mail logs are never quoted.** `mac-mail.sh` reads Connection Doctor logs
  that hold credentials and message bodies. Its parser prints a closed
  vocabulary (host, port, timestamp, counts, status word, whitelisted reply
  code) and nothing copied from a content line — keep it that way rather
  than adding a "redacted excerpt"; `tests/test_mail.py` feeds it secrets
  and asserts none come back. Its probes are bounded twice (the tool's own
  connect timeout plus `run_with_timeout`), because a network filter can
  hold a connection open, and they run as `nc`/`openssl`, not as Mail: a
  block only the probes see, with a per-app filter active, is WARN, never
  the CRIT "local block" finding. Known limits, by design: a header line
  is bound to the host in its file name, so mail content can only forge
  events for that same host; log timestamps carry no year (display and
  short differences only — age comes from the file mtime, and a log older
  than a day never yields CRIT on its own); the system LibreSSL has no
  `-verify_hostname`, so there the TLS probe checks the chain only.
- **Privacy prompts are opt-in.** Anything that can raise a macOS TCC or
  Automation prompt (app containers in `mac-storage.sh`, System Events login
  items in `mac-startup-items.sh`) runs only behind an explicit flag
  (`--deep`, `--login-items`), because an unanswered prompt blocks until the
  timeout. The one exception is `mac-mail.sh`: reading Mail's log folder is
  the tool's purpose, so calling it is the opt-in; the read is bounded
  (`run_with_timeout`) and an unanswered prompt ends as the INFO
  "could not read" finding.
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
  interface and suggest-hint tool names + parameters (`tests/test_server.py`),
  fixture-driven script findings + `lib-assess.sh`
  (`tests/test_scripts_findings.py`), per-defect regressions and lib-common
  helpers (`tests/test_review_regressions.py`), `investigate_mail` and the
  stuck-system-extension check against anonymised fixtures
  (`tests/test_mail.py`, `tests/fixtures/`), network and backup raw-output
  normalization (`tests/test_raw_fixtures.py`), and pin parity — ruff in
  `pyproject.toml` vs `.pre-commit-config.yaml`, SHA-pinned actions
  (`tests/test_project_config.py`) — alongside `bash -n`, shellcheck, and the
  CI smoke job (runtime < 90s and FINDING grammar per script).
