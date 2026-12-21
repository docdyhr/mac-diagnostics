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
| Shell syntax | `/bin/bash -n mac_diagnostics_mcp/scripts/*.sh` (the scripts run under `/bin/bash` 3.2 only) |
| Shell lint | `shellcheck --shell=bash mac_diagnostics_mcp/scripts/*.sh` |
| Run the MCP server | `mac-diagnostics-mcp` (console script) or `python -m mac_diagnostics_mcp.server` |

CI (`.github/workflows/ci.yml`) runs lint + shellcheck on ubuntu, and pytest
plus a live script smoke test on macOS: Python 3.13 only on a pull request,
3.11–3.13 on a push to `main` (macOS minutes are the private repo's main
Actions cost). The macOS jobs are separate named jobs, not a matrix, because
the `Protect main` ruleset requires each name. Pre-commit hooks are
configured in `.pre-commit-config.yaml`.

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
  `lib-backup.sh`, shared by live jobs and raw-output fixtures; the bounded,
  parallel `du` pass of `mac-storage.sh` lives in `lib-storage.sh`. Each script is
  standalone, takes `--stdout` plus optional flags, and prints a plain-text
  report. These do all the real work and can be run directly without Python.
- `mac_diagnostics_mcp/runner.py` — `run_diagnostic(script_name, **kwargs)`
  shells out to a script in a new process session (`LC_ALL=C`, fallback GUI
  `PATH`), converting kwargs to CLI flags and dropping `None`/`False`.
  `run_diagnostic_structured(...)` wraps that into the `DiagnosticResult`
  dict the MCP tools return (`include_report=False` omits prose when only
  findings are needed). Scripts listed in `runner.METRIC_KEYS` also return
  `metrics`: their `KEY: value` markers as a dict (ints where they are whole
  numbers), so the values survive `include_report=False`. Add a script's
  markers there when callers need a value that is not itself a finding.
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
In `--stdout` mode `echo_command` prints only `command_summary` — the first
line, with the scripts directory and `$HOME` shortened and a line count for
an inline script — because the full `bash -c` body was most of a report and
ended with the checkout path. `MAC_DIAG_FULL_COMMANDS=1` restores the full
text; Desktop and `--out` reports always carry it. A failed command is named
by the same summary. Never print a tool's raw error line into a report
(`tmutil` errors can name a destination): classify it and print the class.

**Per-check coverage is separate from health.** `run()` in `lib-common.sh`
emits `CHECK:OK:<name>` when a collection command exits zero and
`CHECK:UNKNOWN:<name>: command exited N` on failure/timeout;
`print_skipped_checks()` emits `CHECK:SKIPPED`. Use `check_result` for manual
or semantic checks (`ISSUE` is available when a check detects a problem).
A probe that exits zero but could not read its datum prints
`CHECK_STATE: unknown <reason>` (also `issue` / `skipped`) in its own output;
`semantic_check_result` then reports that instead of `OK`, for `run()` jobs
and `collect_backup_job` alike. The last declaration wins and a non-zero exit
still overrides it. Use it whenever a normalizer can answer `unknown`; a job
that reads several values names every unreadable one in a single line
(`test_no_backup_probe_reports_ok_over_an_unknown_value` walks stubbed
failing runs and fails where a backup probe prints `X: unknown` under an `ok`
check; give a new marker a stub that fails it).
Outside `backup_audit`, `tests/test_unknown_checks.py` holds the same rule for
the probes it names (not for every marker): it fails a probe's data tools with
`PATH` stubs and pairs each failure with the tool's real "nothing there"
answer. Capture a tool's exit status before
parsing its output: piped straight into `awk`/`grep`/`wc`, or behind
`|| true`, a failed tool reads as "none" or 0 (a failed `ioreg` was "no
battery", a failed `launchctl list` "0 loaded"). An empty list is an answer
only when the tool exited 0; where the tool always prints something
(`networksetup -listallhardwareports`, `systemextensionsctl list`,
`pmset -g assertions`, `pmset -g log`), no output is `unknown` too, and `scutil --proxy` must also show
its `<dictionary>`. Non-empty output of the wrong shape is otherwise still
read as an answer, except where a test says so (`route -n get default` needs
its `interface:` field, `npm outdated --json` a JSON object of objects). An
answer is its text together with an exit status the tool gives for that
answer: text that reads as an answer from a tool that then failed is
`unknown` (`df`, a `tmutil destinationinfo` listing — its "no destination"
sentence is an answer at any status — `npm outdated` exiting above 1 or
non-zero with nothing listed). The security probes apply this to the
reassuring answer only ("FileVault is On" needs 0 or 2, "assessments enabled"
and SIP "enabled" need 0, matched on the line `emit_findings` reads): the
alarming answer (Off, disabled, custom configuration) is kept whatever the
exit status, so a real one is never turned into `unknown`. The DNS-sources job reads its three tools through
`network_manual_dns_servers`, `network_dhcp_dns_servers` (DHCPv4, DHCPv6 and
RDNSS, all from `ipconfig getsummary`: there is no `getv6summary`) and
`network_effective_dns_servers`. Every job that
needs the default route calls `network_default_route` (`lib-network.sh`):
IPv4, then IPv6 when IPv4 has none (an interface-scoped IPv6 route is not the
default), with one state (`found` / `none` / `unknown`) for all of them and
`ROUTE_V4_STATE` for ARP, which is IPv4 only. Source a library inside a
`bash -c` job as `source … || exit 1`, so a failed source cannot read as an
answer (every job in `mac-network.sh` does; jobs in the other scripts predate
this). A job that prints markers should bound each tool it reads with
`run_with_timeout` (source `lib-common.sh`), well inside `run`'s own timeout:
a hung tool is then unread (exit 124, "timed out") and the job still prints
its markers and fallbacks, where a job killed by `run` prints none. The ARP,
listening-ports and sharing-ports jobs do; older jobs do not yet. Print a file's first lines before a marker with `awk 'NR <= n'`, not
`head`: a last line without a newline otherwise swallows the marker. Seen on
macOS 27.3 (cause not established): a command gets no ARP entries and no TCP
socket rows when one of its ancestor processes is an ad-hoc-signed program,
with `arp -an` and `netstat` still exiting 0. Both were seen under a uv
Python and Homebrew's GNU `timeout`; the missing ARP entries also under a
Homebrew Python and a Homebrew `bash` that forked. So a
listing that should hold something is not an answer when it is empty. An ARP
table with no address in it is unread when an interface with an IPv4
broadcast address is not reported `inactive` (one with no `status:` line
counts), the default gateway is on one, or `ifconfig` listed
nothing or exited non-zero (`ARP_DUP_MAC: unknown`),
and arp having no MAC for the gateway is an answer (`ARP_GATEWAY_MAC: none`
or `incomplete`) only when the table and the route's interface were read. A `netstat` with no TCP row at
all is unread (`LISTEN_TCP: unknown`, `OPEN_TCP_PORTS: unknown`): `lsof`
there only supplies this user's listeners, it does not vouch for "none".
Both rules can call a truly empty listing unread; that is the cheaper
mistake. `run_with_timeout` therefore runs `/usr/bin/timeout` before any
`timeout` on `PATH` (`MAC_DIAG_SYSTEM_TIMEOUT` names another file or, set
empty, turns it off; tests use both). For the same reason no `bash` is found
through `PATH`: the runner starts a script as `/bin/bash <script>`, every
script's first line is `#!/bin/bash`, and every probe shell is `/bin/bash -c`
or `/bin/bash <file>` (`tests/test_system_bash.py` fails on a `bash` started
by name). The
established-connections section follows the same rule: lsof listing nothing
falls back to netstat, and a netstat with no TCP row makes it `unknown`. Not
guarded: the routing table in `mac-network.sh` reads the same data and stays
`ok` (display only). A key missing from readable preferences is
`not_set` / `not-set`, from unreadable ones `unknown`; tests point
`MAC_DIAG_SU_PREFS_DOMAIN` and `MAC_DIAG_LOGINWINDOW_PREFS_DOMAIN` away from
this Mac's own preferences, and `MAC_DIAG_BREW_PREFIX` away from this Mac's
Homebrew npm (so no test reaches the registry). A pre-computed section
(`append_job_section`), or one written straight into the report, has no check
unless it ends with a `check_result` line, as the two `pmset` sections of
`mac-sleep-investigate.sh`, the memory-pressure and swap sections of
`mac-cpu-memory.sh` and the versions, npm outdated, Bun snapshot and upgrade
sections of `mac-node-update.sh` do.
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
the report as `SKIPPED: <check> (<reason>; use --deep to force)` — skipping
is never silent, and an INFO finding states how many checks were skipped.
`skip_check` takes the reason as an optional second argument (default
`no trigger`); pass the real one when a check is skipped for another cause
(`no Time Machine destination configured`). A trigger input that could not
be read is not "no trigger": `mac-sleep-investigate.sh` runs its gated checks
when either `pmset` capture is unread. The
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
  for stale/unknown evidence about a configured destination or `deep=true`;
  otherwise it emits `CHECK:SKIPPED` with the real reason.
  `tmutil destinationinfo` answering "no destination" is believed unless
  `latestbackup` returns a backup path. A mount failure is no contradiction:
  with no destination configured `tmutil latestbackup` prints "Failed to mount
  backup destination" and exits 0 (macOS 27.3), so `backup_normalize_latest`
  takes the destination state as its second argument and reads that pair as
  `none`. `tmutil listlocalsnapshots` starts with a `Snapshots for … disk /:`
  header, which is not malformed output. tmutil error text is classified
  (`LAST_BACKUP_ERROR` / `LOCAL_SNAPSHOTS_ERROR`: `access_denied`,
  `mount_failed`, `unparsed`) and never printed. An absent `AutoBackup` key in
  readable preferences is `not_set`, not `unknown`. Tests point
  `MAC_DIAG_TM_PREFS_DOMAIN` away from this Mac's own preferences.
- **Storage sizes are decimal GB and the `du` pass is bounded.** `du -sm`
  reports MiB; findings convert with `storage_mb_to_gb` so they match Finder
  and `df -H`. `lib-storage.sh` sizes the heavyweight list and the top level
  of the home folder through a worker pool: each `du` has its own timeout and
  the pass has one deadline well under the 90s cap. A directory is `ok`,
  `partial` (du could not read every subfolder — reported as "at least"),
  `timeout`, `budget` (the pass's deadline came first) or `error`, and each
  unsized one gets a `CHECK:UNKNOWN:du_<path>` line and a finding. A path on
  both lists is sized and counted once. The pool writes to a file under its
  own cap (budget + `STORAGE_DU_GRACE_SECS`; 53 s by default, 68 s with
  `--deep`, so the script ends well inside the runner's 90 s) and the report
  is built from that file afterwards: a `du` stuck in a hung mount ignores
  TERM, and piped straight into the formatter it would take every finished
  size with it. `du -x` stops at mounts below its argument, not at the
  argument, so every candidate is first compared with the mount table
  (`storage_mount_points`, read once): a directory that is, or lies under,
  the mount point of another volume than the home folder's is printed as
  `OTHER_VOLUME_DIR:` with a `CHECK:SKIPPED` line and is never stat-ed or
  walked — a stat on a dead network mount blocks, the mount table does not.
  The comparison is by path text, so a heavyweight directory reached
  through a symbolic link (itself, or a folder above it) is left out
  (`storage_reached_through_link`): du would read a linked leaf as empty and
  count a linked parent's target, wherever it is, as local space.
  When the home folder itself is on another volume (`HOME_VOLUME: other`)
  the report gives sizes but no share of the data volume.
  `MEASURED_PCT_OF_USED` says how much of the used space the sized
  directories explain. A pool that fails outright is `DU_POOL_ERROR`, not a
  time-out. The snapshot count goes through
  `backup_normalize_snapshots`: a failed `tmutil` is `unknown`, never 0.
- **The MCP audit is one Python program on the system `python3`** (3.9 with
  older Command Line Tools: no newer syntax — a test parses it with
  `feature_version=(3, 9)`). It prints a closed vocabulary for anything
  sensitive. An argument is printed only when its shape is plainly harmless
  (`inspect_arg`: a flag name, a number of up to 8 digits, a path, a
  `$VARIABLE` alone or in a path, a URL's scheme, host and plain path,
  ordinary words); everything else becomes a placeholder. "Ordinary" is
  `_wordlike`: every run of letters and digits is at most 24 characters,
  in one case or CamelCase, with few digits — generated key material is
  not, but an all-letters app password is (the stated limit: such a value
  as a bare argument, or after an option whose name does not name a
  secret, prints). A long option written with one dash (`-password`) is
  shown by its first letter only, because `-phunter2` has the same shape;
  it still marks the next argument as a secret. Keep it an
  allow-list: a list of secret shapes to hide is always one shape short
  (the first version leaked camelCase flags, a second `@` in a URL and the
  `command` field; the second a `$` inside a password, a URL password
  holding `/` or `#`, `-pVALUE`, and key material that starts with `/`; the
  third a URL password holding `@` and `/`, and `--server-password`). The
  value after a secret-named option is hidden unless it is a `$VARIABLE`
  (so `--password $ALLCAPS` prints: it cannot be told from a reference), a
  password-manager reference, `true`/`false`, a path or the next option. A
  name is about a secret, not one, when a qualifier word follows its last
  secret word (`--token-limit`, `AUTH_URL`, `--password-stdin`) or a
  setting word is anywhere in it (`--max-tokens`, `--no-auth`); before the
  secret word a qualifier says whose secret it is (`--server-password`).
  A URL's credential is reported even when nothing of the URL is shown. The
  `command` value and a server's `url` go through the same function, and
  env, header and setting NAMES are printed only when they look like names
  (`show_name`). At most `MAX_SERVERS` (300) servers per client are audited;
  the rest are counted (`SERVERS_NOT_AUDITED`). What looks like a credential is reported as
  `ARG_SECRET|client|server|<index, url or command>|reason|certainty` with a
  fixed reason phrase; a secret name is matched by word (`_words`), not by
  substring, so `keycloak` and `--max-tokens` are not secrets. Each server is
  audited inside its own `try`, and JSON is read only from a regular file of
  bounded size (a FIFO would block). Env, header and extension-setting
  values are never read out; Claude
  Desktop's per-server logs (`mcp-server-<name>.log`, last 512 KiB) are
  matched against Claude's own status lines only, and no log text is printed.
  A server name is refused as a log name if it holds a `/`, and a symlinked
  log is not followed. A disabled server's log is not read. `clean()` turns
  square brackets into parentheses, so no config text can print the
  `[MISSING]` tag the findings count; a path that exists but cannot be
  examined is `UNREADABLE` (CHECK `unknown`), not missing, and a command
  that exists but is not an executable file is `[NOT EXECUTABLE]`. A
  script's status comes from the disk even when its path is not shown
  (`<hidden path> [MISSING]`). Log times and exit counts stay in the report: in a
  finding they would change with every app restart and show as a change in
  `compare_last`. The per-server `config fingerprint` is ten decimal
  digits on purpose: `state.py` masks digits when pairing findings, so a
  changed config diffs as one `changed` entry; it hashes exactly what the
  report shows (the displayed arguments, env and header names, counts of
  what is not listed), never a hidden value — so it cannot be used to test
  a guess at one, and a change to a hidden value alone does not show.
  `MAC_DIAG_CLAUDE_CONFIG` and `MAC_DIAG_CLAUDE_LOG_DIR` redirect it in tests.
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
  Automation prompt (app containers and the protected home folders —
  Desktop, Documents, Library, Movies, Music, Pictures — in `mac-storage.sh`,
  System Events login items in `mac-startup-items.sh`) runs only behind an explicit flag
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
  normalization (`tests/test_raw_fixtures.py`), the 2026-12-19 validation
  run's issues #29–#43 — semantic check states, compact command echo, the
  storage `du` pass, `metrics`, and the MCP audit against a synthetic Claude
  Desktop install (`tests/test_validation_issues.py`) — and pin parity — ruff in
  `pyproject.toml` vs `.pre-commit-config.yaml`, SHA-pinned actions
  (`tests/test_project_config.py`) — alongside `bash -n`, shellcheck, and the
  CI smoke job (runtime < 90s and FINDING grammar per script).
