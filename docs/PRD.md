# Product Requirements Document — mac-diagnostics

Status: living document · Last updated: 2026-12-22
Current shipped version: 0.9.0 (2026-12-22)

---

## 1. Vision

`mac-diagnostics` gives AI agents a safe, fast, deterministic toolkit for
diagnosing macOS machines. The agent (in the MCP client) supplies the
reasoning; the project supplies trustworthy eyes and ears. Every design
decision should make the *agent* better at deciding what to check — without
the server itself becoming smart, stateful, or unpredictable.

## 2. Design principles and non-goals

**Principles**

- **Thin server, smart client.** No LLM calls inside the server, ever. The
  MCP client already has an LLM with full conversation context; duplicating
  it adds latency, cost, and a hard dependency for worse results.
- **Findings are the intelligence interface.** Agents read `findings` first
  and prose only for detail. Severity calibration and machine-readable
  structure are therefore product features, not formatting details.
- **Nothing is silent.** Any skipped check, unavailable probe, bounded output,
  timeout, or conditional behavior is reported explicitly (`SKIPPED:`,
  `unknown`, `timed_out`, `truncated`) so the agent can override or avoid an
  unsupported conclusion.
- **Read-only by default.** All tools keep `readOnlyHint=True`. Mutations
  require an explicit opt-in parameter *and* `MAC_DIAG_ALLOW_MUTATIONS=1`.
- **Bounded execution is load-bearing.** 90 s per-script timeout, 500 KB
  output cap, per-check output caps, concurrent checks. Never regress these.

**Non-goals**

- Learned thresholds, anomaly scoring, or "smart" silent skipping — invisible
  to the agent and un-auditable.
- Auto-selecting checks from a machine fingerprint without reporting the
  choice.
- Remediation beyond the single existing guarded mutation
  (`update_node_packages`). This is a diagnostics tool, not a repair tool.
- A GUI, daemon, or background monitoring process.

## 3. Baseline at planning time (v0.2.0)

This section is the starting point the priorities below were set against,
kept for the record; the shipped state is the version line at the top and
the rows marked ✅ in §5.

**Diagnostics** (script + MCP tool each): quick health, sleep, CPU/memory,
disk health, network, crashes, battery, startup items, MCP server audit,
Node/Bun package inspection, Node package updates (guarded mutation).

**Agent infrastructure**: structured tool output (`status` / `findings` /
`report` / `timed_out` / `truncated`), machine-readable findings contract
(`FINDING:<SEVERITY>:<domain>: msg`), three workflow prompts
(`diagnose_slow_mac`, `investigate_sleep_issues`, `weekly_maintenance`),
read-only annotations, mutation guard.

**Known gaps** (from usage analysis, 2026-11):

1. **Security is the largest coverage hole.** Nothing checks FileVault, SIP,
   Gatekeeper, firewall, sharing services, or account hygiene. Startup-items
   inventory exists but makes no assessment (unsigned binaries, suspicious
   paths).
2. **No escalation path between tools.** A disk finding doesn't tell the
   agent what to run next; cross-tool reasoning lives only in the prompts.
3. **All-or-nothing checks.** Every script runs its full check list; the
   only protection against slow checks (`log show`) is the global timeout,
   not relevance.
4. **No memory across runs.** Each run is a snapshot; "what changed since
   last week" — the highest-value maintenance question — is unanswerable.
5. **Coverage gaps in everyday complaints**: backups (Time Machine), Wi-Fi
   quality, "disk full of what", thermal throttling.

## 4. Priority framework

Features are ranked by:

- **Diagnostic value** — how often the gap decides a real troubleshooting
  outcome
- **Architectural leverage** — does it make every other tool smarter
- **Agent fit** — does it strengthen the findings/orchestration contract
  rather than fight it
- **Effort** — S (< 1 day), M (1–3 days), L (> 3 days), estimated against
  the existing script+runner+server+tests pattern

For new work, priority tiers are: **P0** = prerequisite trust hardening,
**P1** = next diagnostic-coverage release, **P2** = following release after
P1 ships. Section 5.1 retains the older release-specific P0/P1/P2 labels as
history; §5.2 is the current backlog.

## 5. Feature backlog, prioritized

### 5.1 Historical backlog and release status

#### P0 — release 0.3.0: "Security + smart orchestration"

Theme: close the biggest coverage gap and make the agent measurably better
at deciding what to check. Ordered by implementation sequence (each item is
independently shippable; later items build on earlier ones).

| # | Feature | Value | Effort |
|---|---------|-------|--------|
| 1 | Findings escalation hints (`suggest:` field) ✅ **shipped 2026-11-20** (0.3.0) | Architectural — gives every tool a "what next" graph | M |
| 2 | Conditional-depth checks with visible `SKIPPED:` lines ✅ **shipped 2026-11-20** (0.3.0) | Bounds runtime by relevance, not just timeout | M |
| 3 | `security_audit` tool (`mac-security.sh`) ✅ **shipped 2026-11-20** (0.3.0) | Closes the largest coverage gap | L |
| 4 | Startup-items assessment upgrade (unsigned/suspicious flags) ✅ **shipped 2026-11-20** (0.3.0) | Small increment once #3 establishes the pattern | S |

#### P1 — release 0.4.0: "Memory + everyday complaints"

| # | Feature | Value | Effort |
|---|---------|-------|--------|
| 5 | Baselines & diffs (`--compare-last`, per-run findings state) ✅ **shipped 2026-11-20** (0.4.0) — [design note](baselines-design.md) | Only feature that adds true judgment; makes `weekly_maintenance` worthwhile | L |
| 6 | `triage(symptom)` tool → ordered tool plan ✅ **shipped 2026-11-20** (0.4.0) | Centralizes symptom→checks routing knowledge | M |
| 7 | Time Machine / backup health ✅ **shipped 2026-11-21** (0.4.0) | Highest-frequency silent-failure domain | M |
| 8 | Storage breakdown ("disk full of what") ✅ **shipped 2026-11-21** (0.4.0) | Natural follow-up to disk findings via escalation hints | M |
| 9 | Wi-Fi quality (RSSI, noise, channel, PHY rate) ✅ **shipped 2026-11-21** (0.4.0) | Complements network connectivity checks | M |

#### P2 — earlier backlog

| # | Feature | Notes |
|---|---------|-------|
| 10 | Software update status (macOS, XProtect defs) | ✅ **shipped 2026-11-21** (0.5.0) — `check_software_updates` |
| 11 | Thermal & fan state | Researched 2026-11-21: `powermetrics` needs root on **all** Macs and the `smc` sampler is gone on Apple Silicon — die temps and fan RPM are unreachable without root/private APIs. No-sudo design ready (thermal pressure via `pmset`/thermald log, battery-pack temp, charge-throttling flags, kernel_task proxy); parked, revisit on demand |
| 12 | Crash trend analysis | ✅ **shipped 2026-11-21** (0.5.0) — extended `investigate_crashes` |
| 13 | Expanded prompt library (security review, pre-travel check) | ✅ **shipped 2026-11-21** (0.5.0) — `security_review` shipped in 0.4.0; `pre_travel_check` closes the item |
| 14 | Peripheral/USB health | Deferred; split into focused tools rather than one noisy inventory. Bluetooth is specified as current item 24; USB/Thunderbolt and display/audio follow separately |
| 15 | Log-volume analysis | Parked as a standalone feature; conflicts with bounded execution. New diagnostics use bounded, triggered queries instead |
| 16 | Network security: DNS-tamper detection + third-party add-ons | ✅ **shipped 2026-11-26** (0.6.0) — extended `investigate_network` (cross-resolver DNS diff, stack-vs-dig, DHCP/manual/effective DNS, /etc/hosts, proxy/PAC, profiles, ARP, lsof attribution) + new `check_network_addons` (Little Snitch incl. Endpoint Security/BPF state, KnockKnock, dnscrypt-proxy; native vs third-party cleanly separated) |
| 17 | Compliance mapping: CIS macOS / mSCP control references on findings, a `compliance_check(baseline)` tool with PASS / FAIL / NOT_ASSESSED coverage, and CIS MCP Server Benchmark checks in `list_mcp_servers` | Proposed 2026-12-12 — [design note](compliance-design.md). Three phases, each shippable alone: (1) `[ref:]` → structured `controls` from a pinned mSCP-generated data file (S); (3) MCP client-config checks (S–M); (2) `compliance_check` (M–L). No CIS text, no sudo, mSCP not a runtime dependency. Remains proposed; not promoted ahead of current items 19–24 |
| 18 | Mail connectivity: Connection Doctor log analysis, port/TLS/DNS probes, local port-block detection; stuck system extension check | ✅ **shipped 2026-12-19** (0.9.0) — new `investigate_mail` (logs + probes + network filters cross-checked; no log content returned) and a stuck-extension WARN in `check_network_addons`, after the 2026-12-18 outage where a Little Snitch upgrade left an old network extension pending uninstall and every IMAP connection on 993 hung |

### 5.2 Current coverage backlog — 2026-12-19 review

Items 19–24 are the active plan, ordered by dependency and diagnostic value.
The P0 trust work lands first; detailed requirements and test contracts are in
§9. Historical priorities above do not change the status of shipped items.

| # | Priority | Feature | Value | Effort |
|---|----------|---------|-------|--------|
| 19 | P0 | Diagnostic truthfulness and per-check coverage ✅ **implemented 2026-12-19 (0.9.0)** — CHECK contract, runner aggregation, status/baseline handling, layered network/HTTPS truthfulness, backup wording and mounted destination/failure-event probes, process-argv privacy, and raw-output fixtures | Makes `unknown` explicit; fixes ICMP-only offline claims, Time Machine overclaims, residual process-argv exposure, and normalization-test gaps | M |
| 20 | P1 | Battery drain and charging analysis | Diagnoses overnight drain, stalled charging, and charge rate instead of reporting battery health alone | M |
| 21 | P1 | Crash signatures and unexpected-restart diagnosis | Groups modern crash reports by cause and distinguishes panics from other restarts | M–L |
| 22 | P1 | Sustained performance, memory, and I/O analysis | Separates transient spikes from sustained pressure; covers Spotlight-related slowdowns | M |
| 23 | P1 | Dynamic storage discovery and targeted drill-down — **first slice implemented 2026-12-19 (0.9.0)**: top-level home enumeration, shared deadline, per-directory states | Finds consumers outside the curated list and accounts for every unscanned branch | M |
| 24 | P2 | Bluetooth reliability diagnostics (`investigate_bluetooth`) | Adds a focused path for peripheral disconnects without a noisy general-hardware dump | M–L |

After item 24, candidates remain separate USB/Thunderbolt and display/audio
tools (#14), Wi-Fi quality trends, IPv6/captive-portal/VPN analysis, startup
behavior and restart loops, opt-in privacy-grant auditing, and broader
developer-environment health. They are not implicitly promoted by this plan.

## 6. Historical P0 specifications (release 0.3.0)

### 6.1 Findings escalation hints

Extend the findings line format with an optional fourth field:

```
FINDING:<SEVERITY>:<domain>: <message> [suggest: <tool>(<args>)]
```

- `lib-findings.sh`: `finding()` accepts an optional `--suggest` argument.
- `runner.extract_findings()`: parses `suggest:` into a structured
  `suggestion` field on the finding dict; absent means no suggestion.
- Semantics: a suggestion is a *hint*, never an obligation; the client
  agent decides. Suggestions must only reference existing tools with valid
  parameters.
- Ship with hints wired into the highest-value paths: disk-full →
  storage breakdown placeholder (until P1 #8, point at `investigate_disk
  (verbose=true)`), sleep wakes + battery report → `investigate_battery`,
  crash findings → `investigate_crashes` with matching window.
- Tests: parsing round-trip in `tests/test_server.py`; findings without
  suggestions unchanged (backward compatible).

**Acceptance**: a client reading structured output can follow a disk-full
finding to its suggested next tool without parsing prose.

### 6.2 Conditional-depth checks

- Each script partitions checks into **fast** (always run: `pmset -g`,
  `df`, `top -l 1`, `spctl --status`) and **expensive** (`log show`,
  recursive scans).
- Expensive checks run iff a fast check produced a triggering finding, or
  the caller passed `--deep`.
- Skipped checks append `SKIPPED: <check name> (no trigger; use --deep to
  force)` to the report — visible, never silent.
- `--deep` is exposed as an optional tool parameter in `server.py` where
  meaningful.
- Preserves all existing bounds (90 s timeout, output caps).

**Acceptance**: a clean machine's `investigate_sleep` completes without
invoking `log show`; a machine with wake findings runs it; both reports
state which path was taken.

### 6.3 `security_audit` tool

New script `mac-security.sh` + read-only MCP tool. Sections (each check
fast; the whole script should complete in < 15 s):

1. **Core protection** — FileVault (`fdesetup status`, CRIT if off), SIP
   (`csrutil status`, CRIT if disabled), Gatekeeper (`spctl --status`,
   WARN if disabled), XProtect version/age (INFO/WARN).
2. **Network exposure** — application firewall state + stealth mode
   (`socketfilterfw`), sharing services (Screen Sharing, Remote Login/SSH,
   Remote Management, File Sharing: INFO if off, WARN if on), listening
   TCP ports cross-referenced to owning processes.
3. **Account hygiene** — automatic login (WARN), guest account (INFO/WARN),
   screensaver password requirement (WARN if off), admin user enumeration
   (INFO).
4. **Persistence spot-check** — for each startup item binary: unsigned or
   notarization-unknown (`codesign`/`spctl -a -t exec`) → WARN; binary in
   user-writable temp-like path → WARN.

- Every actionable item emits a finding; clean checks emit INFO or nothing.
- All commands are read-only; tool keeps `readOnlyHint=True`.
- New workflow prompt `security_review` chains `security_audit` →
  `investigate_startup_items` → `list_mcp_servers`.

**Acceptance**: on a default macOS install the tool returns `ok`/`info`
with zero false WARNs; with FileVault off it returns CRIT with a precise
finding.

### 6.4 Startup-items assessment upgrade

Apply the persistence spot-check from 6.3 inside `mac-startup-items.sh` as
an optional `--assess` flag (default on for the MCP tool), reusing the same
code-signing logic. Keeps both tools consistent without duplicating the
full security audit.

## 7. Release plan

### Current sequence

1. **Trust hardening — item 19 (P0).** Land per-check coverage, layered
   connectivity, Time Machine wording, process-argv fixes, and the shared
   raw-output fixture pattern first. These are independently shippable commits.
2. **Power and stability — items 20–21 (P1).** Battery drain/charging and
   crash signatures/unexpected restarts.
3. **Performance and capacity — items 22–23 (P1).** Sustained sampling and
   dynamic storage discovery.
4. **Device coverage — item 24 (P2).** Bluetooth first; USB/Thunderbolt and
   display/audio remain separate later tools.

Each item must preserve the existing timeout/output bounds and ship with its
§9 acceptance criteria and tests. P1 starts after item 19's contract is in
place; item 24 starts after items 20–23 ship. Compliance (#17) remains a
separate proposal and is not implicitly scheduled by this sequence.

### Historical release record

- **0.3.0** — P0 items 1–4. Suggested branch order: 6.1 (format +
  runner + tests) → 6.2 (touches all scripts, needs CI smoke pass) →
  6.3 → 6.4.
- **0.4.0** — P1 items 5–9. Item 5 (baselines) needs a state-format design
  note before implementation (where state lives, retention, schema
  versioning); write it as part of the 0.3.0 retrospective.
- **0.5.0** — Backlog items 10, 12, 13: software-update status
  (`check_software_updates`), crash/hang trend analysis (extended
  `investigate_crashes`), and the `pre_travel_check` prompt. Item 11
  (thermal) researched and parked — see its backlog row.
- **0.6.0** — Backlog item 16: network security checks. Also fixes a
  pre-existing smoke-test header whitelist that left CI red since 0.4.0,
  and the packet-loss findings that could never fire.
- **0.8.0** — full-project review fixes and hardening: findings that never
  fired or fired on every run (APFS data-volume usage, command-text
  self-matches, stealth mode, screen lock, backup state, crash/hang/panic
  classification and mtime sorting, wake counting, IPv6 DHCP DNS matching,
  `npm outdated --json` error handling, timed-out storage directories),
  argv/MCP-config secret leaks and centralized finding sanitization,
  `com.apple.*` masquerade inspection in `lib-assess.sh`, streaming
  `pmset -g thermlog` replaced by a one-shot thermal snapshot (which also
  closes open question 4), structured runner failure flags and `state.py`
  concurrency locking, `diagnostic_history` multi-run trend tool,
  equal-citizen multi-client MCP auditing, and CI hardening (Python matrix,
  SHA-pinned actions, pinned ruff, macOS shellcheck).
- **0.9.0** (2026-12-22) — Backlog item 18 (`investigate_mail` and the
  stuck system extension check), item 19 (per-check coverage: the CHECK
  contract, raw-output fixtures, mounted backup destination probes), the
  first slice of item 23 (dynamic storage discovery), and fixes so that a
  failed, withheld or hung probe reports `unknown` instead of an answer.
- Historical backlog items were promoted only after the previous release
  shipped and the changelog was reviewed against §3's gap list. Current work
  follows the sequence above instead.

## 8. Open questions

1. ~~Should `suggest:` hints be validated against the tool registry?~~
   **Resolved 2026-11-20**: validated at test time by
   `tests/test_server.py::TestSuggestionHints` (scans scripts, asserts every
   hint names a registered tool) — no runtime startup cost, and CI fails
   loudly on a stale hint.
2. ~~Baselines state location~~ **Resolved 2026-11-20** (see
   [baselines-design.md](baselines-design.md)): `~/.local/state/mac-diagnostics/`
   (XDG state home), one JSONL file per script, `0700`/`0600` permissions,
   works under `uvx`. State logic lives in `runner.py`; scripts stay
   stateless.
3. Does conditional depth change the findings contract version? Proposal:
   treat `suggest:` and `SKIPPED:` as additive, contract stays v1;
   revisit if a client needs to distinguish.
4. ~~Thermal checks (#11) require `sudo powermetrics` on Apple Silicon —
   acceptable to degrade to `pmset -g therm` only, or drop the feature?~~
   **Resolved 2026-11-27**: no sudo needed. `THERMAL_STATE_CMD` combines
   `pmset -g therm` (Intel `CPU_Speed_Limit`) with the
   `com.apple.system.thermalpressurelevel` notification (nominal → sleeping),
   which reports throttling on Apple Silicon; heavy or worse is a WARN.
5. Compliance mapping (#17): which CIS macOS benchmark versions to carry,
   whether `compliance_check` may execute mSCP check strings on MDM-enrolled
   Macs, and whether CIS Level 2 ships with Level 1. See the open questions
   in [compliance-design.md](compliance-design.md).
6. Per-check coverage (#19): should `unknown` affect the top-level `status`,
   or remain separate coverage metadata? Proposal: preserve WARN/CRIT
   precedence and return `incomplete` when no required check yielded usable
   data; otherwise expose unknown counts without masking real findings.
7. Metric history (#20–23): should stable numeric metrics be added to state
   schema v2 with these tools, or in a separate migration? Proposal: emit
   normalized metrics with each new tool now, then migrate history once for
   all tools rather than adding ad-hoc per-script state.
8. Bluetooth identity (#24): when may a device name appear in a finding?
   Proposal: never emit hardware addresses; redact names by default and allow
   the user-supplied `device` filter to select one named device for display.

## 9. Current coverage specifications

### 9.1 Item 19 — diagnostic truthfulness and per-check coverage

**Status:** ✅ implemented 2026-12-19 (0.9.0) — per-check coverage,
layered network truthfulness, backup truthfulness and probes, process-argv
privacy, and raw-output fixtures are complete. Missing Time Machine
configuration no longer implies other backup methods are absent; third-party
product presence is installation-only evidence. Mounted destination/free-space
probes never attempt a mount or server login, and restoreability remains
`not_assessed`. Process listings use `comm`, with static and live secret-argument
regression coverage. Shared `lib-network.sh` / `lib-backup.sh` normalizers and
raw-output fixtures cover the changed ping, HTTPS, TCP, interface, `tmutil`,
`df`, and backupd-log parsers end to end.

**Priority:** P0 · **Effort:** M · **Scope:** shared runner/result contract,
network, backup, process listings, and test fixtures. Land the independent
fixes in small commits; do not couple them to the feature items below.

#### Per-check coverage

Add an additive `checks` list to `DiagnosticResult` and a summary containing
`ok`, `issue`, `unknown`, and `skipped` counts. A check records a stable name,
result, optional reason, and optional normalized metrics. `INFO/WARN/CRIT`
remain finding severities; `unknown` describes missing evidence, not health.

- A script that completes while one probe fails must emit `unknown` for that
  probe rather than silently omitting its metric.
- A script whose required probes all failed must not return a healthy-looking
  `ok` solely because no findings were extracted.
- Existing WARN/CRIT findings always determine at least WARN/CRIT status,
  even when other checks are unknown.
- The findings-line contract stays v1; the MCP result schema gains fields
  additively. Existing `SKIPPED:` behavior remains compatible.

#### Truthfulness fixes

1. **Network:** ✅ implemented 2026-12-19 — interface/link, IP, DNS, TCP, and
   HTTPS are classified separately. ICMP loss means `ICMP unreachable`, not
   `offline`; successful HTTPS overrides ping-only CRIT; failed `curl` has an
   explicit result. General connectivity CRIT requires ICMP, TCP, and HTTPS
   failure; inconclusive combinations are WARN with the evidence named.
2. **Backup:** ✅ wording, destination probes, and restoreability limits
   implemented 2026-12-19. `no Time Machine destination` says only that Time
   Machine cannot run; overall coverage remains unknown. Common third-party
   products are installation-only evidence. `latestbackup` supplies age, never
   a restoreability claim. Bounded `test` / `df -kP` probes verify the exact
   configured mount and report free space; parent-volume capacity is not
   attributed to an unmounted destination, and no mount/server login is
   attempted. A 24-hour backupd failure-event scan is triggered by stale,
   missing, unmounted, or unknown evidence, with `deep=true` as the explicit
   override. Raw log input is capped at 256 KiB and only counts/state are
   returned. Restoreability remains `not_assessed`.
3. **Privacy:** ✅ implemented 2026-12-19 — quick health and CPU/memory use
   `comm`, never `ps ... command`. `test_no_script_prints_full_process_argv`
   rejects `command`, `args`, `aux`, `-ef`, and `pgrep -l` forms, checks safe
   forms for false positives, and verifies a live secret extra argument is
   absent from process-listing output.
4. **Fixtures:** ✅ network and backup raw-fixture slice implemented
   2026-12-19 — `tests/test_raw_fixtures.py` feeds captured command output
   through the same `lib-network.sh` / `lib-backup.sh` normalizers used by live
   jobs, then through `emit_findings`. Fixtures cover empty, denied, malformed,
   localized, and timed-out output, HTTPS `000`, invalid backup timestamps,
   active/malformed interface data, exact/parent-volume mounts, and capped or
   denied backupd logs. Legacy normalized-report fixtures remain compatible.

**Acceptance:**

- Unavailable required checks are visible and cannot produce an all-clear by
  omission; partial results retain their usable checks and findings.
- Both ping targets failing while HTTPS returns 200 produces no connectivity
  CRIT. Ping and HTTPS both failing produces a layered diagnosis, not two
  contradictory findings.
- Missing Time Machine configuration never asserts that every backup method
  is absent; destination and restoreability limits are explicit.
- A mounted destination reports measured free space; `df` output for a parent
  volume is never accepted as destination evidence. An unmounted destination
  does not assert that its server is unreachable.
- The backupd failure-event scan is visibly skipped without a trigger, forced
  by `deep=true`, bounded in time and bytes, and never returns raw log text.
- No diagnostic script prints full process arguments.
- At least one end-to-end fixture per changed normalizer feeds raw command
  output through normalization and then verifies structured findings.

**Tests:** runner status/coverage matrix; ping/HTTPS combinations; curl
failure; Time Machine with and without another backup product; exact/parent
mounts and free-space parsing; deep/trigger/skip behavior; capped, denied, and
malformed backupd logs without content leakage; process-listing static scan
plus live output; raw-output normalization, malformed output, and permission
failures; schema compatibility for existing MCP clients.

### 9.2 Item 20 — battery drain and charging analysis

**Priority:** P1 · **Tool:** extend `investigate_battery` /
`mac-battery.sh` · **Effort:** M

Add `since` (default `12h`) and retain all existing health checks. Normalize
power source, charge percentage, charging/external-power state, adapter
wattage where available, and explicit optimized/paused-charging state. Parse
battery percentage and power-source transitions from `pmset -g log` into
continuous sleep, battery-powered, and charging intervals.

For each valid bounded interval, calculate total percentage change, elapsed
hours, and percentage points per hour. Attach sample quality: `complete`,
`interrupted`, `insufficient`, or `unreadable`. Never calculate a rate across
reboots, missing samples, daylight-saving discontinuities, or power-source
changes.

**Findings:**

- INFO: measured drain/charge rate with its exact interval and sample quality.
- WARN: at least 10% drain during continuous sleep lasting four hours or more.
- WARN: external power connected, charge below 80%, optimized charging not
  active, and no charge progress for at least 60 minutes.
- INFO: explicitly reported optimized/paused charging, not a stalled-charge
  warning.
- Unknown: insufficient or unreadable samples; never invent a rate.
- Excessive sleep drain suggests `investigate_sleep` with the same `since`.

**Acceptance:**

1. A valid overnight interval reports charge change, duration, and hourly
   drain; mixed sleep/wake samples become separate intervals.
2. Reboots, missing timestamps, and DST transitions suppress rate calculation.
3. Desktop Macs retain their explicit no-battery result.
4. Optimized charging holds do not produce stalled-charging WARNs.
5. Existing capacity, cycle-count, and condition findings are unchanged.
6. `triage("battery drains overnight")` routes to battery then sleep with
   matching windows.

**Tests:** real-shaped `pmset`/`ioreg` fixtures for sleep, wake, charge, and
source transitions; multiple intervals; reboot/DST/missing-sample cases;
optimized versus stalled charging; desktop and missing-adapter cases; exact
10%, four-hour, and 60-minute boundaries; privacy and argv regression checks.

### 9.3 Item 21 — crash signatures and unexpected-restart diagnosis

**Priority:** P1 · **Tool:** extend `investigate_crashes` /
`mac-crashes.sh` · **Effort:** M–L

Parse modern `.ips` metadata and payload as separate components; retain legacy
`.crash`/`.panic` fallback parsing. Normalize process/version, exception type,
subtype/code/signal, termination reason/namespace, crashed thread, responsible
process, panic string, and implicated third-party module when present.

Build a versioned signature from stable cause fields, initially
`process | exception_type | termination_reason | implicated_module`. Keep
signature grouping separate from per-app counts. Add optional validated `app`
filtering and a bounded previous-shutdown/unexpected-restart check; `deep`
forces related unified-log queries. Missing evidence is unknown.

**Findings:**

- WARN: one crash signature occurs at least three times in the window.
- CRIT: kernel panic in the window; name a module only with direct evidence.
- WARN: confirmed watchdog termination or repeated memory-pressure kill.
- WARN: unexpected restart without a matching panic, without claiming a
  hardware cause.
- INFO: distinct signatures and counts; nonfatal faults remain separate.

**Acceptance:**

1. Modern `.ips` files yield structured exception and termination fields.
2. Different signatures from one app remain distinct; sequence suffixes and
   retired reports do not duplicate a signature.
3. Malformed/truncated reports yield parse-unknown without aborting the scan.
4. Unexpected restart without panic evidence is not labeled a kernel panic.
5. Paths, usernames, memory contents, and arbitrary payloads stay out of
   findings; existing crash/hang/OOM/fault/panic classifications remain valid.

**Tests:** modern `.ips` with one-line and pretty JSON; legacy reports; several
signatures per app and one signature across versions; malformed/missing keys;
panic with/without a module; unexpected restart, normal shutdown, watchdog,
and power-loss shapes; signature stability; sanitization and output caps.

### 9.4 Item 22 — sustained performance, memory, and I/O analysis

**Priority:** P1 · **Tool:** extend `investigate_cpu_memory` /
`mac-cpu-memory.sh` · **Effort:** M

Add `samples` (default 3, maximum 5), `interval` (default 2 s, maximum 5 s),
and an optional exact executable-name `process` filter. Collect repeated
per-process CPU/power, memory pressure, swap, `vm_stat` deltas, bounded
`iostat` throughput/transactions, read-only Spotlight status via `mdutil`, and
existing thermal state. Default added sampling stays below 15 seconds and the
maximum remains well below the 90-second runner cap.

Throughput is never described as latency without a real latency measurement.
Process filtering uses `comm`, never argv or a command-line regex.

**Findings:**

- WARN: a process uses at least 100% CPU in two or more consecutive samples;
  a single-sample spike is INFO `transient`, not sustained.
- WARN/CRIT: sustained memory pressure under the existing severity model.
- WARN: material swap growth during the interval, with the delta reported.
- INFO: measured I/O throughput and deltas.
- INFO: Spotlight indexing active; WARN only when sustained related CPU and
  confirmed indexing coincide.
- Unknown: failed or insufficient comparable samples.

**Acceptance:**

1. One spike does not create sustained-CPU WARN; consecutive spikes do.
2. Counter resets and negative deltas are rejected, not reported as growth.
3. Spotlight indexing alone is not a fault; disk throughput is not latency.
4. Process filtering exposes no argv.
5. Default and maximum configurations meet their documented runtime bounds.

**Tests:** transient/sustained sequences; processes entering/leaving samples;
memory improvement/deterioration; swap growth and counter resets; malformed
`iostat`; Spotlight on/off/denied/unavailable; sample/interval caps and runtime;
static and live process-argv checks.

### 9.5 Item 23 — dynamic storage discovery and targeted drill-down

**Priority:** P1 · **Tool:** extend `storage_breakdown` /
`mac-storage.sh` · **Effort:** M

**Status:** first slice implemented 2026-12-19 (0.9.0, issues #35–#37) —
`lib-storage.sh` sizes the curated list and the top level of the home folder
in parallel under one deadline; every directory is measured or marked
`partial`, `timeout`, `budget` or `error` with a `CHECK:UNKNOWN` line; sizes
are decimal GB; `metrics` carries `measured_mb`, `volume_used_mb`,
`measured_pct_of_used` and `unsized_count`. Still open: the `path` / `depth`
parameters, drill-down below the top level, the large-file listing, and
per-consumer metrics for history.

Add an optional absolute `path`, `depth` (1–3), and a shared scan deadline
below 90 seconds. Supplement the curated developer-directory pass with bounded
top-level enumeration and largest-consumer drill-down. Add a capped large-file
listing; size alone never implies that a file is safe to delete.

Every branch is measured or marked `permission-denied`, `timeout`, `vanished`,
`budget-exhausted`, `filesystem-boundary`, or `symlink-skipped`. Preserve
same-filesystem scanning by default. Emit stable consumer path/size metrics
for later history migration.

**Findings:** retain 5 GB INFO and 10 GB WARN consumer thresholds; INFO for the
largest measured consumers and large files; unknown with reason for unmeasured
branches; WARN when deadline exhaustion makes coverage incomplete.

**Acceptance:**

1. Consumers outside the curated list are discovered.
2. Hidden, spaced, and Unicode paths work; option-like input cannot become a
   command flag.
3. Filesystem boundaries are not crossed by default.
4. One slow/unreadable directory does not erase other results; every skipped
   branch is accounted for.
5. Shared deadline and output caps hold, and repeated runs expose comparable
   size metrics rather than only threshold findings.

**Tests:** nested trees with spaces/Unicode/dotfiles/symlinks; fake `du` for
large/empty/denied/vanished paths; per-directory and shared deadlines; path and
flag injection; filesystem boundaries; stable ordering; output caps; metric
diffs for growth, shrinkage, and newly discovered consumers.

### 9.6 Item 24 — Bluetooth reliability diagnostics

**Priority:** P2 after items 20–23 · **New tool:** `investigate_bluetooth` /
`mac-bluetooth.sh` · **Effort:** M–L

Parameters: `since` (default `24h`), `deep` (default false), and optional
user-supplied `device`. Fast checks cover controller presence/power, connected
and paired devices, supported battery/connection properties, and relevant
service state. Triggered/deep bounded unified-log checks normalize
`bluetoothd` connect/disconnect/reset events and known disconnect reasons.
Unknown reasons are counted as unknown, never explained speculatively.

USB/Thunderbolt, measured Wi-Fi interference, audio routing, and displays stay
out of scope and remain separate tools.

**Findings:** INFO for powered-on state and device counts; WARN for repeated
per-device disconnects or controller resets in the window; INFO for no
connected devices; unknown for inaccessible controller/device/event data.
`wifi_quality` may be a contextual suggestion, never proof of interference.
Findings contain no Bluetooth MAC addresses; names are redacted by default
except for the explicitly selected device filter.

**Acceptance:**

1. Missing/unsupported Bluetooth returns explicit unsupported/unknown coverage,
   not generic health; no connected devices is INFO.
2. Disconnects are counted per redacted device and window, with event pairs
   ordered correctly and abandoned entries excluded.
3. Unknown reasons are not attributed to interference.
4. Expensive checks are visibly skipped unless triggered or `deep=true`.
5. Bluetooth/AirPods/mouse/keyboard/trackpad symptoms route to this tool; no
   hardware address enters structured findings.

**Tests:** controller present/absent/off/unavailable; multiple devices and
isolated/repeated disconnects; out-of-order, duplicate, malformed, and denied
logs; unknown reasons and changing names; address/injection redaction; exact
device filtering; deep triggers and `SKIPPED:` lines; positive and negated
triage symptoms.
