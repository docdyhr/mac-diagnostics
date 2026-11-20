# Baselines & diffs — design note (0.4.0, PRD item 5)

Status: proposal · Author: agent + owner session 2026-11-20
Resolves PRD §8 open question 2 (state location).

## Problem

Every tool run is a stateless snapshot. "Boot volume is 92% full" is a fact;
"boot volume grew 8 GB since last week" is judgment. Cross-run memory is the
highest-value missing capability and what makes `weekly_maintenance` more
than a repeated snapshot.

## Non-goals (carried from the PRD)

- No daemon, no background monitoring, no scheduling.
- No anomaly scoring or learned thresholds — the diff is explicit data; the
  agent supplies judgment.
- State must never break a diagnostic run. A corrupt or unreadable state
  store degrades to "no comparison available", never to a tool failure.

## Design

### Where the logic lives: `runner.py`, not the scripts

Scripts stay dumb and stateless. The runner already sees the structured
findings, so it is the right place to record and diff:

1. Script runs as today and prints its report.
2. `run_diagnostic_structured()` extracts findings as today.
3. If the tool was called with `compare_last=True`, the runner reads the
   script's state file, computes the delta, and adds a `"delta"` key to the
   structured result.
4. The runner then appends the current run to the state file.

Recording happens on **every** server-side run (not only when comparing), so
a baseline always exists for the next comparison. Standalone CLI runs of the
scripts do not record state — scripts never touch the state dir.

### Storage

```
~/.local/state/mac-diagnostics/          # $XDG_STATE_HOME if set
  mac-quick-health.jsonl                 # one file per script
  mac-security.jsonl
  ...
```

- One JSON object per line, append-only. No read-modify-write on the happy
  path; pruning is the only rewrite.
- Per-user, not per-install — works under `uvx mac-diagnostics-mcp` with no
  checkout, surviving reinstalls.
- Directory `0700`, files `0600`: findings can contain usernames (admin
  lists) and config details.

### Record schema (v1)

```json
{
  "v": 1,
  "ts": "2026-11-20T23:30:00+01:00",
  "script": "mac-quick-health.sh",
  "params": {"since": "12h"},
  "status": "warn",
  "findings": [
    {"severity": "WARN", "domain": "disk", "detail": "boot volume / is 92% full"}
  ],
  "metrics": {"disk_pct": 92}
}
```

- `v`: schema version. Readers ignore unknown fields; a `v` higher than
  supported → skip the record (forward compatibility for downgrade cases).
- `params`: the tool kwargs (excluding `compare_last`). Comparisons only
  match runs with identical params — a 1h sleep window must not diff against
  a 24h window. If no param-identical run exists, fall back to the most
  recent run and set `"params_mismatch": true` in the delta.
- `metrics`: optional small numeric map extracted from findings details
  (first integer in the detail string), enabling "grew 8 GB" phrasing. Best
  effort; absence is fine.

### Finding identity and the diff

Findings contain variable numbers, so identity uses a **normalized key**:

```
key = (severity, domain, mask_numbers(detail))
```

`mask_numbers` replaces every run of digits with `#`, so
"boot volume / is 92% full" and "boot volume / is 96% full" share a key and
diff as a *changed* finding (old value, new value, metric delta) rather than
one resolved plus one new.

Delta structure added to the tool result:

```json
"delta": {
  "compared_to": "2026-11-13T09:00:00+01:00",
  "params_mismatch": false,
  "new": [...],
  "resolved": [...],
  "changed": [{"key": "...", "was": "92% full", "now": "96% full"}],
  "status_change": "info -> warn"
}
```

### Tool surface

Every read-only tool gains `compare_last: bool = False`. The runner pops it
before kwargs→flag conversion, so scripts never see a `--compare-last` flag
they don't understand. Default False keeps one-off investigations stateless
in their *output*; `weekly_maintenance` switches to `compare_last=True`.

### Retention

Append-only with lazy pruning: on write, if the file exceeds 100 records,
rewrite with the most recent 50. At ~1 KB/record, worst case is ~100 KB per
script per year of weekly runs — negligible.

### Failure handling

- Any state I/O or JSON error → caught, `"delta": {"error": "..."}` or
  omitted entirely, run result otherwise unaffected.
- Corrupt lines are skipped individually on read.

## Acceptance

1. Run `quick_health_check` twice with a finding changed in between → second
   call with `compare_last=True` reports it under `changed` with both values.
2. A run identical to its baseline → empty `new`/`resolved`/`changed`, and
   `status_change` absent.
3. `chmod 000` the state dir → tools still return full results, `delta.error`
   set, exit clean.
4. State files are `0600` under `~/.local/state/mac-diagnostics/`.
5. Scripts (`bash -n`, shellcheck, CI smoke) untouched — no script changes.

## Test plan

- `tests/test_runner.py`: record/append/prune round-trip against a tmp
  state dir (env override `MAC_DIAG_STATE_DIR`); identity masking; param
  matching and mismatch fallback; corrupt-line skipping; failure injection
  proves runs still succeed.
- `tests/test_server.py`: `compare_last` accepted by tools and never leaks
  into script argv (extend `TestArgBuilding`-style capture).

## Explicitly deferred

- Cross-*tool* trends ("crash count rising across months") — v1 diffs one
  script against its own history only.
- Interactive baselines for CLI users (`--save-baseline` on scripts) — the
  runner-level design can add this later without format changes.
