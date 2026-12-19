# Product Requirements Document — mac-diagnostics

Status: living document · Last updated: 2026-12-18
Current shipped version: 0.8.1 (2026-12-18)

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
- **Nothing is silent.** Any skipped check, bounded output, timeout, or
  conditional behavior is reported explicitly (`SKIPPED:`, `timed_out`,
  `truncated`) so the agent can override.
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

Priority tiers: **P0** = next release (0.3.0), **P1** = following release
(0.4.0), **P2** = backlog, revisit after P1 ships.

## 5. Feature backlog, prioritized

### P0 — release 0.3.0: "Security + smart orchestration"

Theme: close the biggest coverage gap and make the agent measurably better
at deciding what to check. Ordered by implementation sequence (each item is
independently shippable; later items build on earlier ones).

| # | Feature | Value | Effort |
|---|---------|-------|--------|
| 1 | Findings escalation hints (`suggest:` field) ✅ **shipped 2026-11-20** (0.3.0) | Architectural — gives every tool a "what next" graph | M |
| 2 | Conditional-depth checks with visible `SKIPPED:` lines ✅ **shipped 2026-11-20** (0.3.0) | Bounds runtime by relevance, not just timeout | M |
| 3 | `security_audit` tool (`mac-security.sh`) ✅ **shipped 2026-11-20** (0.3.0) | Closes the largest coverage gap | L |
| 4 | Startup-items assessment upgrade (unsigned/suspicious flags) ✅ **shipped 2026-11-20** (0.3.0) | Small increment once #3 establishes the pattern | S |

### P1 — release 0.4.0: "Memory + everyday complaints"

| # | Feature | Value | Effort |
|---|---------|-------|--------|
| 5 | Baselines & diffs (`--compare-last`, per-run findings state) ✅ **shipped 2026-11-20** (0.4.0) — [design note](baselines-design.md) | Only feature that adds true judgment; makes `weekly_maintenance` worthwhile | L |
| 6 | `triage(symptom)` tool → ordered tool plan ✅ **shipped 2026-11-20** (0.4.0) | Centralizes symptom→checks routing knowledge | M |
| 7 | Time Machine / backup health ✅ **shipped 2026-11-21** (0.4.0) | Highest-frequency silent-failure domain | M |
| 8 | Storage breakdown ("disk full of what") ✅ **shipped 2026-11-21** (0.4.0) | Natural follow-up to disk findings via escalation hints | M |
| 9 | Wi-Fi quality (RSSI, noise, channel, PHY rate) ✅ **shipped 2026-11-21** (0.4.0) | Complements network connectivity checks | M |

### P2 — backlog

| # | Feature | Notes |
|---|---------|-------|
| 10 | Software update status (macOS, XProtect defs) | ✅ **shipped 2026-11-21** (0.5.0) — `check_software_updates` |
| 11 | Thermal & fan state | Researched 2026-11-21: `powermetrics` needs root on **all** Macs and the `smc` sampler is gone on Apple Silicon — die temps and fan RPM are unreachable without root/private APIs. No-sudo design ready (thermal pressure via `pmset`/thermald log, battery-pack temp, charge-throttling flags, kernel_task proxy); parked, revisit on demand |
| 12 | Crash trend analysis | ✅ **shipped 2026-11-21** (0.5.0) — extended `investigate_crashes` |
| 13 | Expanded prompt library (security review, pre-travel check) | ✅ **shipped 2026-11-21** (0.5.0) — `security_review` shipped in 0.4.0; `pre_travel_check` closes the item |
| 14 | Peripheral/USB health | Noisy output varies by machine; needs curation design |
| 15 | Log-volume analysis | Conflicts with bounded-execution principle; needs sampling design |
| 16 | Network security: DNS-tamper detection + third-party add-ons | ✅ **shipped 2026-11-26** (0.6.0) — extended `investigate_network` (cross-resolver DNS diff, stack-vs-dig, DHCP/manual/effective DNS, /etc/hosts, proxy/PAC, profiles, ARP, lsof attribution) + new `check_network_addons` (Little Snitch incl. Endpoint Security/BPF state, KnockKnock, dnscrypt-proxy; native vs third-party cleanly separated) |
| 18 | Mail connectivity: Connection Doctor log analysis, port/TLS/DNS probes, local port-block detection; stuck system extension check | ✅ **shipped 2026-12-19** (unreleased) — new `investigate_mail` (logs + probes + network filters cross-checked; no log content returned) and a stuck-extension WARN in `check_network_addons`, after the 2026-12-18 outage where a Little Snitch upgrade left an old network extension pending uninstall and every IMAP connection on 993 hung |
| 17 | Compliance mapping: CIS macOS / mSCP control references on findings, a `compliance_check(baseline)` tool with PASS / FAIL / NOT_ASSESSED coverage, and CIS MCP Server Benchmark checks in `list_mcp_servers` | Proposed 2026-12-12 — [design note](compliance-design.md). Three phases, each shippable alone: (1) `[ref:]` → structured `controls` from a pinned mSCP-generated data file (S); (3) MCP client-config checks (S–M); (2) `compliance_check` (M–L). No CIS text, no sudo, mSCP not a runtime dependency |

## 6. P0 specifications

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
- Backlog items are promoted only after the previous release ships and the
  changelog is reviewed against §3's gap list.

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
