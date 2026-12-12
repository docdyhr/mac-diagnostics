# Compliance mapping — design note (PRD item 17)

Status: proposed, not implemented · Author: agent + owner session 2026-12-12

How the CIS Benchmarks, the NIST macOS Security Compliance Project (mSCP) and
the CIS MCP Server Benchmark can feed `mac-diagnostics` without breaking the
PRD principles (thin server, findings first, nothing silent, read-only,
bounded execution).

## Problem

`security_audit` already checks most of what a hardening baseline asks about
(FileVault, SIP, Gatekeeper, firewall, remote services, autologin, guest
account, screen lock). Its findings are not linked to any control framework,
though. A user who asks "is this Mac CIS Level 1?" gets findings an agent has
to map by hand. Nothing says which baseline rules were checked and which were
not.

## Sources and what each is good for

| Source | Form | Licence | Role here |
|---|---|---|---|
| mSCP 27.1 (`usnistgov/macos_security`) | YAML rules with a shell check, the expected result and references (CIS benchmark ID per macOS version, 800-53r5, 800-171r3, CIS Controls v8, DISA STIG, CCE) plus baselines (`cis_lvl1_macos_27.0`: 97 rules, `cis_lvl2_macos_27.0`: 115) | CC BY 4.0 | The machine-readable source: rule IDs, cross-references, check logic to learn from |
| CIS Apple macOS 27 Benchmark v1.0.0 (Nov 2026) | PDF | CIS terms: free for non-commercial use, no redistribution or third-party hosting in any format; quoting needs CIS permission | The label people ask for. We carry only its section numbers (as mSCP already does), never its text |
| CIS MCP Server Benchmark v1.0.1 (2026-11-24) | PDF, 55 recommendations in 10 sections, audits written for Ubuntu 24.04/systemd | Same CIS terms | Ideas for MCP client-config checks on the Mac, and a yardstick for this server itself |

The audit commands in the MCP benchmark assume Linux and systemd, so none of
them run here as written. Only the intent of some recommendations carries
over to client configs on macOS.

## Why not run mSCP's checks as they are

A heuristic classification of the 97 CIS Level 1 checks in mSCP 27.1 (pattern
match on the check commands, so approximate):

| Check kind | Rules | Why it matters |
|---|---|---|
| Reads a managed-preferences (profile) domain, e.g. `objectIsForcedForKey` | ~42 | On an unmanaged Mac these fail even when the setting is on, because no profile enforces it. `os_gatekeeper_enable` is one: Gatekeeper on, check fails |
| Likely needs root (`launchctl print system`, `/etc/security`, `pwpolicy` for other users) | ~27 | The project has no sudo and will not add it |
| Needs an organisation-defined value (`$ODV`) | 11 | No value exists outside an organisation's own baseline |
| Plain checks that run as the user | ~25 | Usable as they are |

Run as-is, the checks would report most of a well-configured personal Mac as
non-compliant. That is a confidently wrong finding, the class of bug 0.8.0
spent a release removing. mSCP checks whether a setting is **enforced**;
`mac-diagnostics` reports whether it is **in effect**. The design keeps that
difference visible instead of hiding it.

## Non-goals

- No CIS benchmark text in the repo, the wheel or tool output: no titles, no
  rationale, no audit or remediation prose. Section numbers only.
- No sudo, no new privileged path.
- mSCP is not a runtime dependency. A maintainer generates a pinned data file
  from a release checkout; users never need mSCP installed.
- No configuration profiles, no remediation, no "fix it" output (PRD
  non-goal: diagnostics, not repair).
- No compliance score or pass percentage that hides what was not assessed.

## Phase 1 — control references on existing findings (S)

### Contract change

`finding` in `lib-findings.sh` gains an optional `--ref <mscp_rule_id>[,<id>…]`,
usable together with `--suggest`. The emitted line keeps one fixed order:

```text
FINDING:WARN:security: FileVault is off [ref: system_settings_filevault_enforce] [suggest: …]
```

- The sanitiser neutralises a literal `[ref:` in the message, as it already
  does for `[suggest:`, so untrusted text cannot forge a reference.
- `runner.py`'s finding regex adds an optional `[ref: …]` group before the
  `[suggest: …]` group and strips it from `detail`.
- The runner resolves each mSCP rule ID against the pinned data file and adds a
  `controls` list to the finding:

  ```json
  "controls": [{"mscp": "system_settings_filevault_enforce",
                "cis_macos_27": "2.6.6", "cis_level": 1,
                "nist_800_53r5": ["SC-28", "SC-28(1)"]}]
  ```

- An ID missing from the data file still produces `{"mscp": "<id>"}`, never an
  error. A test fails CI instead (below).
- Additive in the sense of PRD §8 open question 3: findings without a ref are
  unchanged, and the contract stays v1.

### Baselines are unaffected

`state.py` keys a finding on `domain|mask_numbers(detail)`. Because the ref is
stripped from `detail` before storage, adding or changing a ref does not
produce spurious `new`/`resolved` deltas against older baselines.

### What a reference means

A reference means "this finding is evidence about that control", not "the Mac
complies". The `security_audit` docstring and the README say so.

### Initial mapping (from mSCP 27.1)

All 12 rules below are in `cis_lvl1_macos_27.0`. The CIS IDs come from each
rule's `references.cis.benchmark.macos_27` field.

| `mac-security.sh` check | mSCP rule | CIS macOS 27 | 800-53r5 |
|---|---|---|---|
| FileVault on | `system_settings_filevault_enforce` | 2.6.6 | SC-28, SC-28(1) |
| SIP enabled | `os_sip_enable` | 5.1.2 | AC-3, AU-9, CM-5, SI-7, … |
| Gatekeeper enabled | `os_gatekeeper_enable` | 2.6.5 | CM-14, CM-5, SI-3, SI-7(1), … |
| Firewall on | `system_settings_firewall_enable` | 2.2.1 | AC-4, CM-7, SC-7, … |
| Firewall stealth mode | `system_settings_firewall_stealth_mode_enable` | 2.2.2 | CM-7, SC-7, SC-7(16), … |
| SSH (port 22) listening | `system_settings_ssh_disable` | 2.3.3.4 | CM-7, CM-7(1), AC-17 |
| Screen Sharing (5900) | `system_settings_screen_sharing_disable` | 2.3.3.1 | AC-3, AC-17 |
| Remote Management (3283) | `system_settings_remote_management_disable` | 2.3.3.5 | CM-7, CM-7(1) |
| SMB file sharing (445) | `system_settings_smbd_disable` | 2.3.3.2 | AC-3, AC-17 |
| Automatic login | `system_settings_automatic_login_disable` | 2.13.3 | IA-2, IA-5(13) |
| Guest account | `system_settings_guest_account_disable` | 2.13.1 | AC-2, AC-2(9) |
| Screen-lock delay | `system_settings_screensaver_ask_for_password_delay_enforce` | 2.11.2 | AC-11 |

The AFP (548) and wildcard-listener checks have no single matching rule and
stay unreferenced.

### Data file and generator

- `mac_diagnostics_mcp/data/controls.json`, added to
  `[tool.setuptools.package-data]` next to `scripts/*.sh` so `uvx` installs
  get it. Each entry has the mSCP rule ID, mSCP's own rule title (mSCP wording,
  CC BY 4.0), the CIS macOS ID and level, 800-53r5, and the check kind
  (Phase 2). A header records the mSCP release and commit it came from.
- `tools/gen_controls.py <mscp checkout>` writes it, deterministically
  (sorted keys) so a regeneration diff shows only real changes. It is a
  maintainer tool and is not shipped in the wheel. It runs PyYAML under
  `python -I` against the checkout, which is untrusted input.
- A `NOTICE` file gives the CC BY 4.0 attribution to the mSCP authors and
  states that CIS section numbers are references only.

### Tests

- Every `--ref` ID used in any script exists in `controls.json`, in the style
  of `TestSuggestionHints`.
- Runner parsing covers ref only, suggest only, both, and a forged `[ref:` in
  the message body.
- `controls.json` loads, each entry has the required keys, and no field holds
  more than an ID or an mSCP title (a length cap guards against pasted CIS
  prose).

## Phase 2 — `compliance_check(baseline)` tool (M–L)

A read-only tool, `compliance_check(baseline="cis_lvl1", compare_last=False,
include_report=True)`, backed by a new `mac-compliance.sh`.

- **Rule set** comes from `controls.json`. It covers the whole baseline, not
  just the rules we can check, so the coverage counts are honest.
- **Every rule gets exactly one outcome:**
  - `PASS` or `FAIL` when the script has a probe of the effective state for
    it. Probes are hand-written bash in the style of the existing checks
    (`spctl --status`, `fdesetup status`, `csrutil status`, the socketfilterfw
    state, `sysadminctl`).
  - `NOT_ASSESSED` with a reason otherwise: `needs-root`, `needs-mdm-profile`,
    `needs-org-value` or `no-probe-yet`.
- **Findings:** a `FAIL` carries `[ref: …]` from Phase 1 and the same
  severity `security_audit` gives the same probe (CRIT for FileVault or SIP
  off, WARN for Gatekeeper off, INFO for stealth mode off). Probes that
  `security_audit` lacks default to WARN. One
  `INFO` finding states the coverage, e.g. "CIS L1: 31 pass, 4 fail, 62 not
  assessed (27 need root, 24 need an MDM profile, 11 need an organisation
  value)". Nothing is silent.
- **Drift:** `compare_last=True` works with no extra code and shows a rule
  moving from PASS to FAIL between runs.
- **Bounded:** probes run under the existing per-check caps; the 90 s script
  timeout still applies.
- **MDM-enrolled Macs:** there, a profile-domain rule can be assessed as
  mSCP intends. Whether to run mSCP's own check strings from the data file
  is open question 2.

Shares code with `security_audit` via `lib-assess.sh` helpers rather than
duplicating probes. Each probe lives in one place and is called by both
tools.

## Phase 3 — CIS MCP Server Benchmark checks in `list_mcp_servers` (S–M)

`mac-mcp-servers.sh` already parses Claude Desktop, Claude Code, Cursor, VS
Code and Windsurf configs and redacts secrets. Add these findings, each with a
`[ref:]`-style pointer to the MCP benchmark section (a second reference
namespace, `cis_mcp_1_0`, in `controls.json`):

| Check | MCP benchmark § | Severity |
|---|---|---|
| A secret-shaped value passed as a command-line argument (`--token`, `--api-key`, `--password`, bearer strings) | 3.1.1, 6.2 | WARN |
| A literal secret in a server's `env` block (value never printed; name only) | 3.1.1 | INFO, or WARN when the config file is group- or world-readable |
| A client config file readable by group or others | 6.2 | WARN |
| A server launched unpinned: `npx -y pkg`, `pkg@latest`, `uvx pkg` with no version | 8.2 | INFO |
| A remote server URL using plain `http://` (not localhost) | 2.2 | WARN |
| Project-scoped server definitions (`projects.*.mcpServers` in `~/.claude.json`) | 4.1.2 | INFO (count and project paths) |

Redaction rules from 0.8.0 still apply: no finding ever includes a secret
value, even partly. The secret-argument check reuses the parser's existing
`redact_arg` / `_is_secret_flag` logic, counting what it redacts rather than
adding a second detector.

The report's own "npx server not working" advice currently suggests
`npx -y <package-name>@latest`. That is the unpinned pattern 8.2 warns
against, so Phase 3 rewrites it to pin a version.

### This server against the same benchmark

Stated as "appears to meet". The owner checks it against the benchmark text
before any wording goes in the README.

| MCP benchmark § (topic) | `mac-diagnostics-mcp` |
|---|---|
| 2.1 (transport) | stdio only, no network listener |
| 3.1.1 (credentials) | Holds no credentials or tokens |
| 3.2.3 (mutation control) | The one mutating path needs `apply=True` **and** `MAC_DIAG_ALLOW_MUTATIONS=1`; it does not rely on tool annotations |
| 10.2 (resource limits) | 90 s timeout, 500 KB output cap, per-check caps |

## Order and effort

1. Phase 1 (S): contract, data file with the 12 rules, generator, NOTICE,
   tests. Shippable alone; useful at once to agents answering "which CIS
   controls did that touch?".
2. Phase 3 (S–M): independent of Phase 2. Pure config parsing, no new
   privileges, and closes a gap in a tool people already run.
3. Phase 2 (M–L): needs the full generator output and a probe per rule; ship
   with a modest probe set and let `no-probe-yet` shrink release by release.

## Open questions

1. Which CIS benchmark versions to carry: `macos_27` only, or every version
   mSCP maps (`macos_26`, `macos_15`)? Proposal: the running OS's major
   version, picked at run time and named in the output, with the latest as
   fallback.
2. On MDM-enrolled Macs, should `compliance_check` execute mSCP's check
   strings from the pinned data file? They run as the user and are reviewed at
   generation time, but executing shell from a data file is a new class of
   risk for this project. Proposal: no in the first release; revisit if
   enrolled-Mac users ask.
3. Does `profiles status -type enrollment` report enrollment without root on
   macOS 27? Verify before Phase 2 relies on it.
4. CIS Level 2: offer `baseline="cis_lvl2"` from day one (cheap once the data
   file exists), or wait until Level 1 probe coverage is reasonable?
