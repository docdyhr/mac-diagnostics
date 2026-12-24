# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security
- Raise the minimum `fastmcp` version from 3.4.10 to 4.2.11 (still `<5`) to exclude releases affected by GHSA-6hqr-xhrp-282v, GHSA-c2xp-w798-5c6j, GHSA-rr78-9cpj-xghq and GHSA-qj57-rjw3-rgx3. FastMCP 3.x is no longer supported: its fixed release (3.4.17) and 4.2.11 cannot share one lower bound. The server uses stdio with no OAuth, background tasks, mounted servers or FastMCP client, so none of these paths is known to be reachable here; the floor keeps installs off the affected releases.

## [0.9.0] — 2026-12-22

### Added
- **Per-check coverage in diagnostic results** — shared shell checks emit additive `CHECK:OK` / `CHECK:UNKNOWN` / `CHECK:SKIPPED` lines (`CHECK:ISSUE` is available for semantic checks), which the MCP runner returns as structured `checks` plus a `coverage` summary. An `ok` check means collection ran, not that the domain is healthy. A CHECK-aware run with no usable checks is `incomplete` unless WARN/CRIT findings take precedence, is excluded from baselines, and returns an explicit delta error when comparison was requested; mixed usable/unknown coverage keeps normal severity status. Legacy reports without CHECK markers retain their old behavior. CI validates CHECK grammar. (PRD item 19, first slice.)
- **Shared raw-output normalizers and fixtures** — `lib-network.sh` and `lib-backup.sh` are now the single parsing path for live probes and tests. `tests/test_raw_fixtures.py` runs anonymized raw ping, curl, route/ifconfig, and `tmutil` fixtures through those functions and then through `emit_findings`, covering empty, denied, malformed, localized, and timed-out output. Ping parse failures stay unknown instead of becoming packet loss; malformed curl output cannot become HTTPS success; unreadable backup state is not reported as none; invalid latest-backup timestamps produce unknown age and a WARN. Legacy normalized-report fixtures remain supported. (PRD item 19, raw-fixture slice.)
- **Mounted backup destination and failure-event evidence** — `backup_audit` now verifies the exact configured mount with bounded `test` / `df -kP` probes and reports measured free space without attributing a parent volume's capacity to an unmounted destination. No mount or server login is attempted. A 24-hour `backupd` failure-event scan runs only for stale/missing/unmounted/unknown evidence or `deep=true`; raw input is capped at 256 KiB and only counts/state are returned. Skips, timeouts, permission failures, and capped results are explicit. Restoreability remains `not_assessed`. (PRD item 19, backup-probe slice.)
- **`investigate_mail` MCP tool** (`mac-mail.sh`) — diagnoses why Mail cannot reach its servers from three sources: Mail's Connection Doctor logs (each host and port classified never connected / TLS failed / login rejected / OK), active probes (TCP to 993, 143, 587 and 465 plus 443 as a control, TLS handshakes, system DNS against 1.1.1.1) and the local network filters (Little Snitch, LuLu, VPN, proxy, stuck system extensions). Two or more unrelated providers failing on one port while other ports answer is reported as CRIT `local block on port N`. Parameters: `hosts`, `log_dir`, `probe`, plus `compare_last` and `include_report`. Read-only and open-world; `probe=false` contacts no host.
  - No log content is ever returned: the logs hold credentials and mail, so the parser emits host names, ports, timestamps, counts and reply codes only.
  - Every probe has two timeouts (its own, and an outer kill): a network filter can accept a connection and hold it open.
  - Probes run as `nc`/`openssl`, not as Mail. A block seen only by probes while a per-app filter (Little Snitch, LuLu) is active and Mail's log shows no failure is WARN, not CRIT; so is a block seen only in a log older than a day.
  - Without logs, an INFO finding explains how to turn Connection Doctor logging on.
- **Stuck system extension check** in `check_network_addons` (and `investigate_mail` when connections fail): WARN for an extension in state `terminated waiting to uninstall on reboot`, and for one bundle ID loaded in two versions. The restart advice names the uptime once the Mac has been up two days or more. Shared code: `parse_sysext_list` / `sysext_markers` in `lib-common.sh`, `emit_sysext_findings` in `lib-findings.sh`.
- **`triage` routes** for mail symptoms (`mail`, `email`, `imap`, `smtp`, `inbox`, `connection doctor`) to `investigate_mail`, and `extension` / `network filter` to `check_network_addons`.
- **`metrics` in structured results** — `backup_audit` and `storage_breakdown` return their normalized values (destination, reachability, last-backup age and error class, snapshot count, percent full, measured MB, …) as a `metrics` dict, so they survive `include_report=false` instead of living only in the prose report. Whole numbers are ints; a value the run never printed is left out. (#32)
- **`list_mcp_servers` audits Claude Desktop extensions** — every extension under `Claude Extensions/` is listed with its version, enabled state and whether its entry point exists; a disabled extension's paths are not checked, and an unreadable manifest is a WARN. (#38)
- **`list_mcp_servers` reads each server's last launch from Claude Desktop's logs** (`~/Library/Logs/Claude/mcp-server-<name>.log`, last 512 KiB): started, exited unexpectedly (WARN), or no start confirmation, plus earlier unexpected exits and a failed start for Cowork/Code sessions. Only Claude Desktop's own status lines are matched; no log text is returned. The logs describe Claude Desktop's launches — another client may load a different set of servers. (#43)
- **`list_mcp_servers` reports credentials in arguments** — arguments beyond the first are read, and a token, the value of a secret-named option (`--api-key`, `--clientSecret`), an authorization header, a URL or connection-string password, or a URL query credential is reported by position and kind (`args[2], password in a URL`), not by value. The `command` field and a server's `url` are checked the same way. An argument is printed only when its shape is plainly harmless (a flag name, a short number, a path, a `$VARIABLE`, a URL's host and plain path, ordinary words); anything else is hidden, and so is whatever follows a secret-named option. Long key-like strings are INFO. Secret-named env and header values stored in plain text are counted per client. Limits: a value made only of ordinary-looking words (letters in one case or CamelCase, few digits — which includes an all-letters app password), given as a bare argument or after an option whose name does not name a secret, cannot be told from a harmless word and is printed; `--password $ALLCAPS` is taken for a variable reference; at most 300 servers per client are audited (the rest are counted and reported). (#39)
- **`list_mcp_servers` emits `CHECK` lines** — one per server, extension, client and runtime, so `checks` / `coverage` are no longer empty. A missing command or script is `issue`; a runtime missing from the audit's own `PATH` is `unknown`, since the client builds a different one; a server marked `disabled` is `skipped`, and an entry that cannot be read is `unknown` without costing the rest of the audit. (#41)
- **`list_mcp_servers` findings carry a config fingerprint per server and extension** (the command, arguments, env names and url as the report shows them — never an env value or a hidden argument), so `compare_last` shows a server added, removed or reconfigured instead of only a changed count. A change to a hidden value alone does not show. `compare_last` pairs findings that differ only in digits by their subject (the text before the last colon) before it pairs by position, so removing `db1` is not reported as `db2` changing. (#42)
- **`storage_breakdown` sizes the top level of the home folder** as well as the curated heavyweight list, and says how much of the used space the sized directories explain. The privacy-protected folders (Desktop, Documents, Library, Movies, Music, Pictures, the Trash) are sized only with `deep=true`. (#37, PRD item 23 first slice)

### Changed
- **CI runs one macOS job on pull requests.** The repository is private and macOS runner minutes cost ten Linux minutes, which used up the account's included Actions minutes in December 2026. A pull request now runs `Test (macOS, Python 3.13)` only (Lint (ubuntu) still runs pytest on the 3.11 floor); a push to `main` runs all three macOS jobs. The jobs are named separately instead of a matrix so the `Protect main` ruleset's three required check names still report: a job skipped by its `if` counts as passing. A newer push to a pull request cancels its superseded run.
- **MCP reports no longer embed script source.** In `--stdout` mode each command is echoed as a one-line summary (`$ bash -c <inline script, 28 lines>`) with the scripts directory and home folder shortened; the full `bash -c` bodies were most of a report and ended with the local checkout path. `MAC_DIAG_FULL_COMMANDS=1` restores them, and reports written to a folder are unchanged. `backup_audit` no longer prints a raw `tmutil` error line; the error is classified (`LAST_BACKUP_ERROR: access_denied | mount_failed | unparsed`). (#33)
- **A probe that ran but could not read its datum is `unknown`, not `ok`.** Probes declare it with a `CHECK_STATE:` line; every `backup_audit` probe that can answer `unknown` and `storage_breakdown`'s usage probe do. (#31)
- `storage_breakdown` sizes directories in parallel under one time budget (45 s, 60 s with `deep=true`) instead of 6 s per directory, so large directories such as `/Applications` get a size. A directory that still cannot be sized is reported with its reason (timed out, budget ran out, could not be sized) and a `CHECK:UNKNOWN` line; a partially readable one is reported as "at least". A typical run takes longer than before (about 40 s on a large disk). A `du` that cannot be stopped no longer costs the sizes that did finish. A directory that is, or lies under, the mount point of another volume is named and skipped without being touched (a dead network mount would block), and when the home folder is itself on another volume its sizes are not presented as a share of the data volume. (#37)
- `storage_breakdown` finding texts changed (decimal GB, new coverage findings) and `list_mcp_servers` gained per-server findings, so the first `compare_last` after upgrading shows them as new/resolved once.
- `triage` runs `backup_audit` ahead of the disk tools for symptoms that name Time Machine or snapshots ("Time Machine snapshots filling disk"); the `snapshot` / `snapshots` keywords now route to it. (#34)

### Fixed
- **`investigate_disk` never reported a failing SSD.** `diskutil info` pads the value (`SMART Status:              Failing`), and the findings matched one space, so neither the Failing CRIT nor the Verified INFO could fire on a real Mac. The SMART job now reads physical disks only (not the synthesized containers and disk images, one per mounted simulator runtime) and prints one `SMART_STATUS:` line per disk, which is all the findings read. A disk list or a disk's info that could not be read, or a job that did not finish, is an `unknown` check and a WARN naming the disk; a disk that does not report SMART is its own INFO instead of being counted as verified.
- **Sections that were empty or said "not found" when a tool failed now say `unknown`.**
  - `investigate_cpu_memory`: the `top` snapshot and both `ps` lists. The memory pressure and swap sections had no check line at all: they now have one, with `MEMORY_FREE_PCT: unknown` / `SWAP_USED: unknown`, a WARN, and the unified-log search run instead of skipped (an unread trigger is not "no trigger"). A figure printed by a tool that then failed is not used.
  - `quick_health_check` marks the same two figures unread when `memory_pressure` or `sysctl vm.swapusage` fails or prints no figure.
  - `investigate_network`: the established-connections section is `unknown` when lsof lists none and netstat lists no TCP socket (macOS 27.3 under an ad-hoc-signed ancestor), instead of an empty `ok`.
  - `inspect_node_packages`: node, npm, bun and uv on PATH whose `--version` (or `npm config get prefix`, `uv tool list`, the `~/.bun/bin` listing) fails are `unknown`, not "not found" or a blank.
  - `update_node_packages` had no check lines: the version, npm outdated and Bun snapshot sections (and, with `apply`, the upgrade steps) now carry one, and a version that could not be read says "failed", not "not found".
  - `MAC_DIAG_BREW_PREFIX` names the Homebrew prefix to use (tests: one with no npm, so no run reaches the registry).
- **A hung `arp`, `ifconfig`, `netstat` or `lsof` no longer silences its check, and an unread default route is a finding** (Sourcery's comments on #49). The ARP job (`investigate_network`) and the listening-ports jobs (`investigate_network`, `security_audit`) bound each tool inside the job, so a hung one reads as unread: the WARN, the `unknown` markers and lsof's list of this user's listeners are kept, and the check names "netstat timed out" instead of "command exited 124". A default gateway that could not be determined is now a finding, not only an `unknown` check: when the route could not be read at all it is added to the existing WARN ("default-route interface could not be determined — …, and gateway identity was not checked"), so one cause is one WARN; when only the ARP job's read failed it is its own WARN. An lsof stopped by its timeout is said to be possibly incomplete above whatever rows it printed. An interface with an IPv4 broadcast address and no `status:` line now counts as a LAN, so an empty ARP table beside it is unread rather than "no duplicates". The test that `run_with_timeout` prefers `/usr/bin/timeout` now fails when the command is not bounded at all.
- **Scripts and their probes ran under whatever `bash` came first on `PATH`.** Follow-up to the entry on withheld ARP and TCP data below. Every script began `#!/usr/bin/env bash`, and every probe shell was `bash -c` (91 of them) or `bash <file>` (4), all looked up on `PATH`. With Homebrew's bash (ad-hoc signed) first on `PATH`, `investigate_network` read no ARP entry and no TCP socket even when the script itself was started as `/bin/bash script.sh`: its probes ran under Homebrew's bash. Seen on macOS 27.3 with the whole script: 2 of 24 checks `unknown` (`ARP_DUP_MAC`, `LISTEN_TCP`), 0 after this change. The runner now starts each script as `/bin/bash <script>`, each script's first line is `#!/bin/bash`, and every probe shell is `/bin/bash`. Scripts already had to run under its bash 3.2: a GUI MCP host's `PATH` has no Homebrew. Not changed: a script started explicitly by Homebrew's bash (`/opt/homebrew/bin/bash script.sh`), or by an MCP server whose own Python is ad-hoc signed, still has that program as an ancestor.
- **`investigate_network` reported a home router's IPv6 resolvers as a DNS takeover.** Found in a live run on 2026-12-21 (macOS 27.3): the WARN "effective default resolver(s) … match neither manual nor DHCP DNS config — a VPN, profile, or local DNS proxy has taken over DNS" named two IPv6 addresses that were the router's own. The router hands them out by DHCPv6 (option 23) and in its router advertisement (RDNSS). The job read IPv6 DNS servers with `ipconfig getv6summary`, which macOS 27.3 does not have (it prints its usage and exits 1), and its parse of `ipconfig getsummary` matched neither the `DNS_SERVERS` nor the `rdnss` line where getsummary lists them. Both are now read, so `DNSCFG_DHCP` includes the DHCPv6 and RDNSS servers.
  - The three DNS sources now go through normalizers in `lib-network.sh` that read each tool's exit status. A failed `networksetup -getdnsservers` was `DNSCFG_MANUAL: none (DHCP)`; a failed `scutil --dns` was `DNSCFG_EFFECTIVE: none`, which skipped the comparison. Each is now `unknown`, and so is `DNSCFG_DHCP` from an `ipconfig getsummary` that failed after printing. An unread `scutil --dns` makes the check `unknown`; with a default route found, so does an unread manual or DHCP source, and the reason names it.
  - A service list (`networksetup -listnetworkserviceorder`) that failed was read as "no service for this interface", and the Wi-Fi service's DNS settings were read in its place. It is now `DNSCFG_SERVICE: unknown` and `DNSCFG_MANUAL: unknown`. An interface the list was read without, such as a VPN tunnel (`utun`) holding the default route, is `none (interface … has no network service)`: nothing is configured for it, so its resolvers are still compared and a VPN that took over DNS is still the WARN.
  - With no default route, or one that was not read, the sources come from a guessed service and interface (Wi-Fi, `en0`) and are no longer compared: their answers could WARN about the resolvers of the network actually in use.
  - A resolver that matches no source is no longer a WARN when that source may simply be unread: the manual configuration, or the DHCP one when no manual servers are set. An INFO says it was not matched to a source. A resolver outside a manual list is still the WARN whether or not DHCP was read, since manual servers replace the DHCP ones. The WARN names only the resolvers that match neither source.
- **An `ifconfig` that failed was read as if it had answered, in the ARP section of `investigate_network`.** Review follow-up to the entry below: the two `ifconfig` reads there dropped the exit status. The interface list from an `ifconfig` that exited non-zero no longer says "no active LAN", so an ARP table with no address in it is then `ARP_DUP_MAC: unknown`, not `none`. The default route's interface line from an `ifconfig` that exited non-zero no longer makes the route point-to-point, and `arp` having no entry for the gateway (or an incomplete one) is then `ARP_GATEWAY_MAC: unknown`, not `none` or `incomplete`. A table with addresses in it from an `arp -an` that exited 0, and a gateway MAC from an `arp` that exited 0, are answers whatever `ifconfig` did. No `ifconfig` that prints part of its list and then fails has been seen; the cases are tested with stand-ins.
- **What macOS withheld from the server was reported as "nothing there".** Found in a live run on 2026-12-20 (macOS 27.3): there, a command got no ARP entries and no TCP socket rows when one of its ancestor processes was an ad-hoc-signed program, while `arp -an` and `netstat` still exited 0. Both were seen under the uv Python running the MCP server and under Homebrew's GNU `timeout`; the missing ARP entries also under a Homebrew Python and a Homebrew `bash`. Why macOS does this was not established. Three checks said `ok` on that empty view:
  - `investigate_network`, ARP section: an ARP table with no address in it, on a Mac with an active interface on a broadcast network or a gateway on one (or whose `ifconfig` listed nothing), is `ARP_DUP_MAC: unknown`, not `none`; so is one from an `arp -an` that exited non-zero. A gateway MAC is taken only from an `arp` that exited 0. A gateway `arp` has no MAC for is `ARP_GATEWAY_MAC: unknown` when the table was not read; before, `unknown` was printed under an `ok` check and the gateway-identity finding was silently missing. One WARN names what was not checked. Where the table and the route's interface were read, `arp` having no MAC for the gateway is an answer, each with the exit status `arp` gives for it: `ARP_GATEWAY_MAC: none` with an INFO finding (no entry: no reply, or nothing sent to it lately) or `ARP_GATEWAY_MAC: incomplete` with a WARN (a request that got no reply). A point-to-point default route (a tunnel) has no gateway MAC to read: no `ARP_GATEWAY_MAC` line is printed for it.
  - `investigate_network`, listening ports: `netstat` listing no TCP socket at all, or exiting non-zero, is `LISTEN_TCP: unknown` with an `unknown` check and an INFO finding; the listeners this user owns are shown instead (`LISTEN_USER:` lines, from `lsof`), and rows a failed `netstat` did print are not. When it was read the section prints `LISTEN_TCP: <n>`. It now lists TCP `LISTEN` rows only: the old filter also matched UNIX socket paths containing "listen".
  - `security_audit`, sharing services: the same condition is `OPEN_TCP_PORTS: unknown`, an `unknown` check and a WARN saying Remote Login, Screen Sharing, Remote Management and File Sharing were not assessed. Before, an audit that could see no system port reported nothing, which read as "no sharing service is on". A port a failed `netstat` did list is still reported.
  - `run_with_timeout` uses the system `/usr/bin/timeout` (macOS 15+) before a `timeout` on `PATH`, so a Homebrew coreutils install no longer hides this data from scripts started by an Apple-signed shell. It cannot help where the MCP server's own Python is the ad-hoc program: there the three checks are `unknown`, on every run. A Homebrew `bash` first on `PATH` is expected to have the same effect (the scripts start with `env bash` and run their probes with `bash -c`; seen with a single `arp` command, not with a whole script; fixed since: see the first entry under Fixed).
  - Not covered: the routing table and the established-connections fallback in `investigate_network` read the same withheld data and still report `ok`. Both are display only; no finding reads them.
- **An answer printed by a tool that then failed was still accepted.** Review comments on #47 named six places; each now reads the exit status with the text:
  - `investigate_disk`, `quick_health_check`, `storage_breakdown`: `df` printing a row and exiting non-zero no longer supplies `BOOT_DISK_PCT` (`BOOT_PCT` in `storage_breakdown`); the value is `unknown`. A `df` that fails on `/System/Volumes/Data` is `unknown` too: `boot_data_volume` no longer falls back to the sealed system volume's percentage.
  - `investigate_disk`: a destination listing from a `tmutil destinationinfo` that exited non-zero is `TM_DESTINATION: unknown`, not `configured`. "No destinations configured" stays `none` whatever the exit status, as in `backup_audit`.
  - `security_audit`: the reassuring answer counts only with an exit status the tool gives for it — "FileVault is On" with 0 or 2 (`fdesetup`'s "On but Busy"), "assessments enabled" and SIP "enabled" with 0. From a tool that failed it is `unknown` with a WARN. The alarming answer (FileVault Off, assessments disabled, SIP disabled or a custom configuration) is kept whatever the exit status, so a real one is never turned into `unknown`.
  - `inspect_node_packages`, `update_node_packages`: `npm outdated` exiting non-zero with nothing listed (`{}`, blank output) was "All global npm packages are up to date"; a listing with an exit status above 1 was counted, as was a JSON object whose values are not package entries; and without a usable Python any output with no `"current"` field was a count of 0. All are `NPM_OUTDATED_COUNT: unknown` now. The Python-less count reads each `"latest"` version, so a package that is not installed (no `"current"`) is counted. The marker can no longer be glued onto an npm error line that has no final newline (which left the check `ok`).
  - `investigate_network`: the layered-connectivity, DNS-sources and ARP sections read the default route through one function (`network_default_route`). A lookup that printed fields and then failed, or exited 0 without an `interface:` field, is `unknown` in all three; before, the DNS and ARP sections used the partial fields or reported "none".
  - `investigate_network`: with no IPv4 default route the IPv6 one is looked up, so an IPv6-only network is no longer "no default-route interface found". The section prints `NET_ROUTE_FAMILY: inet6` and an INFO finding says there is no IPv4 default route. `ARP_GATEWAY_IP` follows the IPv4 lookup alone (`none` there). An interface-scoped IPv6 route (every `utun` has one) is not taken for the default. If the IPv6 lookup fails, the interface is `unknown`, not `none`.
- **A data tool that failed was reported as a definite answer.** A survey that ran every script with its macOS data tools failing (2026-12-20, the class behind #31) found these places where a pipeline or `|| true` hid the exit status. Each now has an `unknown` check and, unless noted, an `unknown` marker and a finding that says the value could not be read:
  - `investigate_battery`: a failed `ioreg` was "no battery detected — desktop Mac".
  - `wifi_quality`: a failed or empty `networksetup -listallhardwareports` was "no Wi-Fi hardware on this Mac".
  - `investigate_startup_items`: a failed `launchctl list` was "0 non-Apple launch services currently loaded". In `investigate_sleep` and `quick_health_check` the same failure was an empty section and "0 third-party launch services loaded"; there the section now fails and its check is `unknown` (no marker, no finding).
  - `investigate_sleep`: a `pmset -g assertions` that failed or timed out was "no active sleep-prevention assertions right now", and a failed `pmset -g log` was `WAKE_EVENTS_IN_WINDOW: 0`. Both sections now carry a check (they had none), so a healthy run counts two more `ok` checks. Either one unread also runs the unified-log checks, which were skipped as "no trigger".
  - `investigate_network`: a `scutil --proxy` that failed or printed no dictionary ("No proxy configuration available") was "no system proxy configured" (new marker `PROXY_STATE: unknown`).
  - `check_network_addons`: a failed `systemextensionsctl list` was WARN "Little Snitch network extension is NOT active" (`LS_EXT_NETWORK` / `LS_EXT_ENDPOINTSEC` are now `unknown`; shared normalizer `network_normalize_ls_extensions`).
  - `investigate_disk`: a failed `tmutil listlocalsnapshots` was "No local snapshots" and a count of 0.
- **A value printed as `unknown` left its check `ok`** in the tools below; the check is now `unknown` and its reason names what could not be read:
  - `security_audit`: FileVault, SIP and Gatekeeper (an unreadable status produced no finding at all; each is now a WARN, and an answer is recognised by its first line because `spctl --status` exits 1 for "assessments disabled"; SIP's "(Custom Configuration)" answers are a WARN of their own, including "enabled (Custom Configuration)", which read as plain "enabled"); the XProtect versions when neither copy reads; automatic-login and guest settings (an unreadable preferences file read as `not-set`), the screen-lock requirement and the admin group (a failed `dscl` printed an empty list).
  - `check_software_updates`: the pending-update list, the automatic-update settings, a last-check date that cannot be parsed, and the XProtect versions when neither copy reads.
  - `investigate_network`: the default-route interface and its link and IP state, both ICMP results, and the DNS-source and ARP sections when the route lookup fails.
  - `investigate_disk`, `quick_health_check`: boot data volume usage (now also a WARN finding; there was none) and, in `investigate_disk`, the Time Machine destination.
  - `inspect_node_packages`: the npm outdated count.
- `check_software_updates` printed `unknown` for an automatic-update key that does not exist (`AutomaticCheckEnabled` on current macOS), the same word as for unreadable preferences. A key missing from readable preferences is now `not_set`. `security_audit`'s `SCREENSAVER_ASKPASSWORD` prints `not-set` when the key cannot be read (it is absent on current macOS, where `sysadminctl` answers); the screen-lock requirement is `unknown` only when neither source answers.
- `investigate_network`: a missing default route ("not in table" from `route`) is `NET_INTERFACE: none` whatever `route`'s exit status, not `unknown`; `ARP_GATEWAY_IP` and the interface in `DNSCFG_DHCP` are `none` then too.
- `backup_audit`'s configuration check stayed `ok` when the automatic-backup setting, the running state or a configured destination's reachability could not be read (the WARN finding said so, `coverage` showed 0 unknown). The check is now `unknown` and its reason names which of the destination, its reachability, the running state and the automatic-backup setting could not be determined. The failure-log scan is `unknown` too when `log show` refuses with exit 0. This finishes #31 for `backup_audit`, whose first fix covered only the destination, latest-backup and snapshot values; probes in other tools that print `unknown` were not covered by that fix (see the two entries above).
- `backup_audit` reported local snapshots as `unknown` on every Mac: `tmutil listlocalsnapshots` begins with a `Snapshots for volume group containing disk /:` header, which the normalizer read as malformed output. (#31, #36)
- `backup_audit` with no destination configured warned that backup metadata "could not be read; Full Disk Access may be missing". `tmutil latestbackup` answers "Failed to mount backup destination" (exit 0) when there is nothing configured; that pair is now read as "no backup", the latest-backup check is `skipped`, and the failure-log scan's skip line gives the real reason ("no Time Machine destination configured") instead of "no stale/unknown trigger". The CRIT for a missing destination is kept: `tmutil destinationinfo` and the Time Machine preferences agreed that none was configured, and a mount failure is not evidence of one. It becomes a WARN "destination could not be determined" only when `latestbackup` returns a backup path. (#29, #30)
- `backup_audit` reported "automatic-backup setting could not be read" when the `AutoBackup` key was simply absent from readable preferences; that is now `not_set`. For a configured destination the unreadable-metadata hint names the actual cause (mount failure or permission refusal). (#30)
- `storage_breakdown` labelled mebibyte-based sizes as "GB", understating them by about 7% (25.8 GB of Ollama models shown as 24 GB). Sizes are decimal GB, as Finder and `df -H` show them; the 5 GB / 10 GB thresholds are decimal too. (#35)
- `storage_breakdown` counted local snapshots as 0 when `tmutil` failed. It now uses the shared normalizer: a failed read is `LOCAL_SNAPSHOTS: unknown` with an INFO finding and a `CHECK:UNKNOWN`. (#36)
- `list_mcp_servers` typed a console script inside a virtualenv (`…/.venv/bin/mac-diagnostics-mcp`, this server's own entry) as `other` and did not check its path. It is `python-venv`, and every absolute command path is checked: missing, not an executable file, or (when a folder cannot be read) not examinable, which is `unknown` instead of missing. A missing script is reported even when its path is not shown. (#40)
- `investigate_network` no longer equates double ICMP loss with a general outage. It now classifies default interface/link/IP, ICMP, TCP 443, and HTTPS separately; HTTPS success overrides ping-only CRIT, curl failures produce explicit findings, and connectivity CRIT requires corroborating ICMP + TCP + HTTPS failure. Inconclusive combinations are WARN with the missing evidence named. `quick_health_check` likewise reports its single failed ping as ICMP-only WARN, not a general outage. Regression tests cover the layered decision matrix. (PRD item 19, network-truthfulness slice.)
- Process listings in `quick_health_check` and `investigate_cpu_memory` now use `comm` instead of `command`, so they do not expose full process arguments that can contain tokens. The static privacy scan now rejects `command`, `args`, `aux`, `-ef`, and `pgrep -l` variants, and a live test proves a secret extra process argument does not appear. (PRD item 19, privacy slice.)
- `backup_audit` and `investigate_disk` no longer claim that missing Time Machine configuration means data is not backed up. Findings now say only that Time Machine cannot run and that overall coverage is unknown. `backup_audit` detects common third-party products as installation evidence only, distinguishes unknown destination/snapshot state from none, and explicitly reports restoreability as `not_assessed`; `latestbackup` is used for age only. (PRD item 19, backup-truthfulness slice.)
- `security_audit` reported the XProtect version of the legacy bundle in `/Library/Apple`, which Software Update fills, instead of the active copy in `/var/protected` that XProtect scans with on macOS 15+. The two differ whenever iCloud has not yet delivered the version Software Update installed (a forced `sudo xprotect update` on that Mac answered "already up to date"): one Mac showed 5380 in `security_audit` while `check_software_updates` (which already read the active copy for its age, since 0.8.0) warned that the definitions were 27 days old. Both tools now read both copies through the shared `XPROTECT_VERSIONS_CMD` / `emit_xprotect_findings`, report the active version, and WARN when the legacy bundle is newer. A test keeps every other script from reading the legacy bundle's version directly.
- `investigate_mail` returned a pass-looking result when it checked no mail server: with Mail's log folder unreadable (a privacy prompt) and no `hosts`, it probed nothing and reported only an INFO "could not read". A run that checked no server, because there were no logs and no hosts, probes were off, or the probes returned nothing, now ends in a WARN that names the way out (`hosts` or `probe=true`).
- The MCP server now reports the package version as `serverInfo.version`. It passed no version to FastMCP, so clients saw FastMCP's own version instead (an 0.8.1 install with FastMCP 4.2.10 reported `4.2.10`).

## [0.8.1] — 2026-12-18

Security release: raises the FastMCP and joserfc dependency floors past
known advisories. No tool, finding or report behaviour changes.

### Changed
- Removed unused internal code (dead-code sweep): the uncalled `runner._cap_output` helper; `_cap_output_with_flag` remains the single output cap.
- Dependencies: dev `ruff==0.17.8` (was 0.17.6), with the pre-commit `ruff-pre-commit` rev moved to `v0.17.8` in step.

### Documentation
- **Compliance mapping design note** (`docs/compliance-design.md`, PRD item 17): how CIS macOS Benchmark IDs and NIST mSCP rules can be attached to findings, how a `compliance_check` tool reports PASS / FAIL / NOT_ASSESSED with honest coverage on unmanaged Macs, and which CIS MCP Server Benchmark recommendations `list_mcp_servers` can check. Proposed only; no behaviour change.

### Security
- Raise the minimum `fastmcp` version from 3.0 to 3.4.10 (still `<5`) to exclude releases affected by GHSA-7xgj-8392-5q4r, GHSA-m8x7-r2rg-vh5g, GHSA-rww4-4w9c-7733 and GHSA-vv7q-7jx5-f767 (also published as PYSEC-2026-2475, PYSEC-2026-2476 and PYSEC-2026-338).
- Require `joserfc>=1.7.6` alongside FastMCP 3.4.10 so its server extra cannot select releases affected by GHSA-9pg5-8c7x-5hfx, GHSA-gg9x-qcx2-xmrh, GHSA-jpxq-7h8p-2q76 and GHSA-w5r5-m38g-f9f9 (also published as PYSEC-2026-2528 and PYSEC-2026-2529).

## [0.8.0] — 2026-12-09

Fixes and hardening from full-project reviews, plus multi-run baseline
history and equal-citizen MCP client auditing. Most fixes addressed
confidently wrong findings rather than errors, so several WARNs appear or
disappear after upgrading — the new values are the correct ones.

### Added
- **`diagnostic_history` MCP tool** — read-only inspection of stored JSONL
  baseline history (`state.py`) for multi-run trend analysis (list all
  recorded scripts or retrieve the last N runs for a tool/script).
- **Equal-citizen MCP client auditing (`mac-mcp-servers.sh`)** — deep path
  health checks and secret-arg redaction now cover Claude Code, Cursor, VS
  Code, and Windsurf configs alongside Claude Desktop, and a missing Claude
  Desktop config emits `INFO` (not `WARN`) when other clients are present.
- **Shared bash helpers** — `python_usable` and `check_npm_outdated` in
  `lib-common.sh`, plus `get_metric_int` / `get_metric_val` in
  `lib-findings.sh`.

### CI
- **Dependabot auto-merge.** New `.github/workflows/dependabot-auto-merge.yml`, a thin caller of `docdyhr/.github/.github/workflows/dependabot-auto-merge.yml` at `v1.1.0` (pinned by commit SHA) on `pull_request`. Patch updates and minor updates of development dependencies get auto-merge once the required checks on `main` pass; majors get the `needs-human` label; anything else, and any `ruff` update, waits for review. It never approves, and it enables nothing while `main` has no required status check. Needs "Allow auto-merge" and a required check on `main`. The weekly `claude-dependabot-merge.yml` caller stays; it now mostly finds nothing to do.

### Fixed
- **Disk-full checks read the sealed system snapshot.** `df /` on APFS
  reports the read-only system volume (~10%); quick health, disk health and
  storage now read `/System/Volumes/Data` (`boot_disk_pct`), so the 85% WARN /
  95% CRIT finally fire. Finding text is now "boot data volume is N% full".
- **Command text no longer triggers findings.** The `$ <command>` lines
  `run()` echoes are excluded before `emit_findings` runs (every line of a
  multi-line command is prefixed). This removes the "no Time Machine backup
  found", "no node binary found on PATH" and "bun not installed" findings
  that fired on every run, and the crashes OOM WARN that matched its own
  section title and `log show`'s filter banner.
- **Crashes:** Apple Silicon `panic-*.ips` panics are counted (they were app
  crashes); `.ips` sequence suffixes (`.0002.ips`) strip cleanly so repeat
  crashes group; `ExcUserFault_*` non-fatal faults are reported separately;
  CPU and disk-write resource `.diag` reports are no longer counted as hangs;
  `trend_scan` avoids `pipefail` SIGPIPE aborts on many distinct apps and
  resolves ShellCheck `SC2337`; recent crash listings sort by mtime instead
  of reverse-alphabetically; the `--deep` gate keys on reports inside the
  window (it was always on); timestamp `since` values work with `log show`.
- **Backup:** "backup running" now matches `tmutil status` (`Running = 1;`);
  APFS `.backup` stamps yield a backup age; a `tmutil latestbackup` failure
  ("Failed to mount") is reported as unreadable instead of as a backup path.
- **Security:** stealth mode "off" is detected; screen-lock password comes
  from `sysadminctl -screenLock status` (the `askForPassword` key is gone on
  current macOS); a valid signature that does not chain to Apple
  (self-signed) is no longer "SIGNED"; the signing cache matches paths
  exactly instead of by substring.
- **Sleep:** wake counting reads real `Wake` / `DarkWake` lines inside the
  window (it searched for "Wake reason", which pmset never prints, so the
  wake trigger was dead); `--since "YYYY-MM-DD HH:MM"` without `--until` no
  longer builds an invalid `log show --last` call; assertion WARNs suggest
  `investigate_startup_items` instead of `investigate_battery`.
- **Thermal:** `pmset -g thermlog` streams until killed, so battery, quick
  health, sleep and cpu-memory always waited out its timeout. Replaced by a
  one-shot snapshot that also reads the thermal-pressure level, so
  throttling is detected on Apple Silicon (heavy or worse is a WARN).
- **Software update:** a failed `softwareupdate -l` (offline, catalog error)
  reports "check failed" instead of "macOS is up to date"; security/Safari
  label matching is case-insensitive and anchored on `* Label: `; XProtect
  age comes from `xprotect version` on macOS 15+ (directory mtime as
  fallback).
- **Network:** one ping target fully reachable and the other fully dark is
  reported as filtering, not an unstable link; DHCP/RA DNS extraction covers
  IPv6 (with `%iface` zone stripping) to eliminate false DNS-takeover WARNs
  on dual-stack networks; the port-53 check ignores the script's own
  `nslookup`/`dig` probes.
- **Node / npm / pip:** `check_npm_outdated` uses `npm outdated -g --json`
  with separated stderr so offline/registry errors emit `unknown` (`WARN`)
  instead of counting `npm error` lines as outdated packages;
  `mac-node-update.sh` guards `python3` against the CLT stub, uses
  `pip list --outdated --exclude-editable --format=json`, and reports
  `APPLIED_STEPS` accurately.
- **Storage:** directories whose `du` times out emit an explicit `INFO`
  finding instead of being silently dropped; added non-TCC developer
  directories (`~/OrbStack`, `~/.ollama/models`, `~/.cache`, `/Applications`).
- **Other:** memory top-20 is sorted by memory; the top-CPU process name is
  no longer cut at the first space; launchd counts include loaded-but-idle
  services and no longer print the count twice; Little Snitch process
  detection no longer counts the script's own jobs; VS Code `servers` and
  Claude Code per-project MCP servers are counted; storage's permanently
  "unknown" purgeable figure is removed; several `cmd | head || fallback`
  branches that could never run now work.
- **`run_with_timeout` perl fallback** kills the whole process group
  (grandchildren included), returns `128+signal` instead of 0, and forwards
  TERM/INT/HUP to its child so a killed caller cannot orphan it.
- **Runner & state:** a script that exits non-zero returns its partial report
  and findings with `status="error"` and `failed=True` instead of raising and
  discarding them; `timed_out`/`truncated`/`failed` flags come from structured
  subprocess results rather than prose-marker sniffing; `validate_time_arg`
  strips whitespace and rejects newlines; timed-out output is capped at
  500 KB like normal output; a timed-out script gets SIGTERM, then SIGKILL
  after 2 s (was SIGKILL only, which skipped cleanup traps); `compare_last`
  on a partial run returns `delta.error` instead of reporting every unreached
  finding as resolved; `state.record_run` uses an advisory `fcntl.flock` lock
  so concurrent runs cannot lose records during pruning.
- **Time windows:** a relative `until` ("2h") is converted to a timestamp
  instead of being passed to `log show --end` verbatim.

### Security
- Process listings (`sleep`, `startup-items`) print executable names only —
  `ps aux` put full command lines, often carrying tokens, into MCP reports.
- `list_mcp_servers` redacts secret-looking config arguments (`--api-key …`,
  `--header`/`-H` values, `Authorization:`-style headers, uppercase
  `NAME=value`, URL credentials and query strings), not just env values.
- Plist-controlled names and paths are sanitized before they enter a
  finding, `finding()` centrally flattens newlines and neutralizes
  `[suggest:` smuggling across every script, `lib-assess.sh` no longer skips
  `com.apple.*` plists in user/admin launch directories, and findings never
  embed pasteable `sudo` commands (including `mac-network-addons.sh`).
- `mac-node-update.sh --apply` checks `MAC_DIAG_ALLOW_MUTATIONS=1` itself,
  not only the MCP server.

### Changed
- `storage_breakdown(deep=True)` / `mac-storage.sh --deep` is required to
  size `~/Library/Containers` and `Group Containers` (they raise privacy
  prompts on Sonoma+). Login items are listed only with
  `investigate_startup_items(login_items=True)` / `--login-items` (System
  Events raises an Automation prompt and then blocked until the timeout).
- `investigate_disk` no longer runs `du` over the home folder (it took most
  of the 90 s budget); per-directory sizes are `storage_breakdown`'s job.
- `update_node_packages(apply=True)` runs inside one 135 s budget (80 s for
  a dry run, under its 90 s cap): a step that would not fit is skipped and
  reported (`BUDGET_SKIPPED`), and Homebrew auto-update is disabled for the
  run. Worst case was 175 s plus 70 s per venv against a 150 s cap.
- Disk findings now read "boot data volume is N% full" (was "boot volume /
  is N% full"), so the first `compare_last` after upgrading shows that
  finding once as resolved + new.
- `quick_health_check`, `investigate_network`, `check_software_updates`,
  `inspect_node_packages`, and `update_node_packages` are annotated
  `openWorldHint=True`.
- Duplicated logic moved into the shared libraries: persistence findings,
  memory/swap and thermal findings, boot-disk usage, `log show` time
  arguments, the launchd and keep-awake listings.
- Dependencies: `fastmcp>=3.0,<5` (was `>=2.0`, unbounded; 2.x ran these
  sync tools on the event loop); dev `ruff==0.17.6`, matched by the
  pre-commit hook (which also now runs `shellcheck`).
- CI: tests run on Python 3.11, 3.12 and 3.13; all third-party actions are
  pinned to commit SHAs; `shellcheck` also runs on `macos-latest`; the smoke
  job fails a script that takes 90 s or more or prints a malformed FINDING
  line, and shows stderr on failure. `publish.yml` refuses to upload a commit
  with no successful CI run.
- Tests: `tests/test_review_regressions.py` (one regression per defect,
  plus a check that every script's own source fed in as command echo changes
  no finding) and `tests/test_project_config.py` (ruff pin parity, bounded
  fastmcp, SHA-pinned actions). Suggest-hint tests now also validate the
  hint's parameters against the tool's schema.

## [0.7.0] — 2026-11-27

### Added
- **Shared shell library (`lib-common.sh`) and portable timeouts** — extracts
  common report initialization, temp-directory cleanup, concurrent job
  launching/collection, and `run_with_timeout` (`timeout` → `gtimeout` →
  `/usr/bin/perl` fallback) across all 16 diagnostic scripts. Removes the hard
  runtime dependency on Homebrew `coreutils` so `uvx mac-diagnostics-mcp` and
  standalone scripts work out of the box on stock macOS.
- **`include_report: bool = True` on MCP tools & `TypedDict` output schemas** —
  callers performing multi-tool sweeps can pass `include_report=False` to
  receive structured `status`/`findings`/`delta` without large prose reports;
  `DiagnosticResult` and `TriageResult` expose full JSON `outputSchema`
  metadata to MCP clients.
- **Expanded `triage` routes** — adds word-boundary routing for
  `check_network_addons` (`little snitch`, `lulu`, `knockknock`, `spoofing`,
  `mitm`, `proxy`, `dnscrypt`), `list_mcp_servers` (`mcp`, `claude desktop`,
  `cursor`), and `inspect_node_packages` (`node`, `npm`, `bun`).
- **`inspect_node_packages` outdated-package finding** — emits an actionable
  `INFO` finding with `[suggest: update_node_packages]` when `npm outdated -g`
  detects available global package updates, and dynamically detects Homebrew
  prefixes (`/opt/homebrew` on Apple Silicon, `/usr/local` on Intel).
- **Fixture-driven script & `lib-assess.sh` test suite**
  (`tests/test_scripts_findings.py`) — tests normalized report findings across
  scripts via `MAC_DIAG_FINDINGS_FIXTURE`, persistence interpreter unwrapping
  via `MAC_DIAG_LAUNCH_DIRS`, and zero-leak `TMPDIR` cleanup in `--stdout`
  mode.

### Changed
- **Persistence assessment (`lib-assess.sh`)** — unwraps shell and language
  interpreters (`sh`, `bash`, `env`, `python*`, `node`, `ruby`, …) in
  `ProgramArguments` to inspect actual target scripts, flags inline `-c`
  commands referencing `/tmp` or `/var/folders` as `TEMP-PATH`, distinguishes
  Homebrew linker ad-hoc signatures (`ADHOC-BREW` → `INFO`) from unnotarized
  third-party ad-hoc binaries (`ADHOC` → `WARN`), prefixes labels with scope
  (`user:`/`agent:`/`daemon:`), and caches `codesign` results without skipping
  later plists that share the same binary or interpreter.
- **Agent-lean `--stdout` output** — human `Suggested interpretation` sections
  are still written to interactive Desktop/`--out` reports, but omitted in
  `--stdout` (MCP) mode to save agent context tokens.
- **Consolidated `mac-mcp-servers.sh` config audit** — replaces six separate
  Python startups reading `claude_desktop_config.json` with a single pass and
  emits explicit `WARN` findings when MCP config JSON is malformed.

### Added
- **`diagnostic_history` MCP tool** — read-only inspection of stored JSONL
  baseline history (`state.py`) for multi-run trend analysis (list all
  recorded scripts or retrieve the last N runs for a tool/script).
- **Equal-citizen MCP client auditing (`mac-mcp-servers.sh`)** — deep path
  health checks and secret-arg redaction now cover Claude Code, Cursor, VS
  Code, and Windsurf configs alongside Claude Desktop, and a missing Claude
  Desktop config emits `INFO` (not `WARN`) when other clients are present.
- **Shared bash helpers** — `python_usable` and `check_npm_outdated` in
  `lib-common.sh`, plus `get_metric_int` / `get_metric_val` in
  `lib-findings.sh`.

### Fixed
- **Locale-independent parsing (`LC_ALL=C`)** — forces C locale in both
  `runner.py` and `lib-findings.sh`, fixing dropped battery capacity findings
  on European locales where `system_profiler` emits UTF-8 non-breaking spaces
  (`97 %`) and decimal-comma `top`/`vm_stat` parsing issues.
- **No leaked `$TMPDIR` folders in `--stdout` mode** — `cleanup_diag_dirs`
  now cleans up both `$JOBS_DIR` and auto-created `--stdout` `$OUTDIR` folders
  on exit while preserving explicit `--out` and interactive Desktop folders.
- **`security_audit` sharing-port visibility and regexes** — switches
  non-loopback listening port detection from unprivileged `lsof` (blind to
  `root` daemons like `launchd`/`sshd`/`smbd`) to `netstat -an -p tcp`, adds
  SMB (`:445`) detection, and fixes over-broad port matching.
- **`investigate_battery` desktop Mac detection** — checks `InternalBattery`
  presence instead of `No batteries` (which never matched `pmset -g batt`), so
  Mac mini / Studio / iMac machines properly emit `BATTERY_PRESENT: no`.
- **`wifi_quality` macOS 15+ SSID redaction & RSSI fallback** — determines
  association from link status / `Current Network Information:` instead of
  redacted SSID strings, and falls back to `SPAirPortDataType` `Signal / Noise`
  when `wdutil` is unavailable without root.
- **`investigate_network` partial packet loss & active-service DNS check** —
  emits a `WARN` finding (suggesting `wifi_quality`) on partial packet loss
  (1–99%), maps the default-route interface dynamically instead of hardcoding
  `"Wi-Fi"`, and compares primary `resolver #1` nameservers against all
  configured/DHCP DNS servers.
- **`quick_health_check` 24h crash counting** — replaces the broken
  `-newer ~/Library/Preferences` predicate with an exact 24h timestamp marker
  file and counts legacy `.crash`/`.panic` alongside `.ips`.
- **Process-group timeout cleanup & incomplete-run baseline protection** —
  `runner.py` starts scripts in a new session (`start_new_session=True`), kills
  the entire process group (`os.killpg`) on timeout, validates `since`/`until`
  formats, appends fallback GUI `PATH` prefixes (`/opt/homebrew/bin`,
  `/usr/local/bin`, `~/.local/bin`, `~/.bun/bin`), marks timed-out or truncated
  runs without `WARN`/`CRIT` findings as `status="incomplete"`, and skips
  recording incomplete runs to `state.py` baselines.
- **Baseline diff accuracy & atomic state files (`state.py`)** — excludes
  severity from `_finding_key` so `WARN` → `CRIT` escalations pair as `changed`
  with `severity_change` instead of `resolved` + `new`, masks MAC addresses
  alongside digits, cancels exact unchanged findings 1-for-1 before grouping,
  creates state files with `0o600` upfront via `os.open`, prunes atomically,
  and surfaces `delta.error` when state files cannot be read.
- **`triage` substring collisions** — compiles keyword patterns with `\b` word
  boundaries so `"hotspot"` no longer matches `"hot"` and `"snapshots"` no
  longer matches `"nap"`.
- **Persistence spot-check: root-only helpers no longer WARN as "unsigned"** —
  binaries readable only by root (e.g. `/Library/PrivilegedHelperTools/*`)
  made `codesign -v` fail with permission denied and were misreported as
  WARN "unsigned binary". They now get a distinct `UNREADABLE` status with
  an INFO finding advising `sudo codesign -v`, and the all-clear INFO
  finding only fires when nothing is unsigned, temp-pathed or unverifiable.
- **Python 3.11 compatibility for TypedDict output schemas** — imports the
  schema `TypedDict` base from `typing_extensions` (now a declared dependency)
  rather than `typing`, which pydantic rejects on Python < 3.12; the MCP server
  imports cleanly on the supported 3.11 floor.

## [0.6.1] — 2026-11-26

### Added
- **`check_network_addons`: Endpoint Security monitors** — Mac Monitor
  detection (app version; `macmonitor status` works without sudo; WARN
  when the app is installed but its Security Extension is not active,
  i.e. no live ES telemetry) and Apple `eslogger` availability
  (built into macOS 13+; event-type count; bounded manual capture
  commands, since streaming requires root).

## [0.6.0] — 2026-11-26

### Added
- **`diagnostic_history` MCP tool** — read-only inspection of stored JSONL
  baseline history (`state.py`) for multi-run trend analysis (list all
  recorded scripts or retrieve the last N runs for a tool/script).
- **Equal-citizen MCP client auditing (`mac-mcp-servers.sh`)** — deep path
  health checks and secret-arg redaction now cover Claude Code, Cursor, VS
  Code, and Windsurf configs alongside Claude Desktop, and a missing Claude
  Desktop config emits `INFO` (not `WARN`) when other clients are present.
- **Shared bash helpers** — `python_usable` and `check_npm_outdated` in
  `lib-common.sh`, plus `get_metric_int` / `get_metric_val` in
  `lib-findings.sh`.

### Fixed
- **`investigate_network` packet-loss findings never fired** — the grep
  window (`-A3`) was too small; the loss line sits ~10 lines below the
  ping section title, so both the CRIT "no outbound connectivity" and the
  INFO "connectivity OK" findings could never trigger. Pre-existing bug.

### Added
- **`check_network_addons` MCP tool** (`mac-network-addons.sh`) — third-party
  network/security tool integrations, cleanly separated from the native
  checks: feature-detected inventory (Little Snitch, LuLu, KnockKnock,
  Netiquette, TaskExplorer, BlockBlock, ReiKey, OverSight, DNSMonitor,
  Wireshark, osquery, dnscrypt-proxy, mitmproxy), Little Snitch daemon and
  version, network-extension state (WARN when installed but not filtering),
  Endpoint Security (BPF) extension state, root-gated CLI data reported
  with the manual sudo command (the script never sudo's), dnscrypt-proxy
  local-resolver probe, and a WARN when multiple DNS-encryption paths are
  active at once (they silently bypass each other). The KnockKnock
  persistence scan (~30s, needs Full Disk Access) and osquery snapshot are
  gated behind `deep=True`; absent tools are skipped explicitly.
- **`investigate_network` DNS-tamper and interception checks** — native
  macOS tools only: cross-resolver answer comparison (default resolver vs
  1.1.1.1, disjoint IP sets → WARN), macOS resolver stack (`dscacheutil`)
  vs direct `dig` divergence detection, manual vs DHCP vs effective DNS
  config comparison, `/etc/hosts` non-default entries (WARN on well-known
  domain overrides), system proxy/PAC detection via `scutil --proxy`,
  configuration-profile inventory, ARP duplicate-MAC detection and gateway
  MAC identity (diffable via `compare_last`), process-attributed
  ESTABLISHED connections via `lsof`, user processes holding port-53
  sockets, and third-party system-extension inventory. Third-party
  integrations (Little Snitch, KnockKnock, …) are deliberately kept out
  of this script and will live in a separate add-ons tool.

## [0.5.0] — 2026-11-22

### Added
- **`check_software_updates` MCP tool** (`mac-software-update.sh`; PRD item
  10) — software-update status: `softwareupdate -l` pending-update list
  (60s budget; security/Safari-labeled pending updates → CRIT, others WARN),
  automatic-update preference reads (checking disabled or critical-update
  installation disabled → WARN), XProtect definition age (WARN >14 days),
  and last successful update-check age (WARN >7 days). Never installs
  anything.
- `triage` gains an update family (`update` / `updates` / `upgrade` /
  `patch`) routing to `check_software_updates` then `security_audit`.
- **`pre_travel_check` workflow prompt** (PRD item 13) — guided
  pre-travel sequence: backup freshness first (the safety net if the
  machine is lost or stolen), then theft exposure via `security_audit`
  (FileVault, autologin, guest account, firewall), pending security
  updates before untrusted networks, battery health, and storage
  headroom — summarized as a go / fix-before-you-go list.

### Changed
- **`investigate_crashes` crash/hang trend analysis** (PRD item 12) — a
  cheap file scan now always runs over the `--since` window: per-app
  crash counts (>=3 in the window → WARN repeat offender), kernel panics
  (CRIT only inside the window; older on-disk panics demoted to INFO),
  JetsamEvent memory-pressure kill files as OOM evidence (WARN), and
  Microstackshots `.diag` hang reports (>=3 per app → WARN). File globs
  modernized — `.ips` and hang `.diag` count alongside legacy
  `.crash`/`.panic`, so current macOS systems no longer report "no crash
  reports on disk" while report files exist. The log-depth gate now also
  triggers on `.ips`-only systems, and the log-grep OOM finding fires
  only when no JetsamEvent files were found (no double reporting).

## [0.4.0] — 2026-11-21

### Added
- **`backup_audit` MCP tool** (`mac-backup.sh`; PRD 0.4.0 item 7) — Time
  Machine health: destination configured (CRIT if none), automatic backups
  enabled, last successful backup age (WARN >3 days, CRIT >7 days), backup
  currently running, local snapshot count (suggests `storage_breakdown`).
- **`storage_breakdown` MCP tool** (`mac-storage.sh`; PRD 0.4.0 item 8) —
  answers "disk full of what?": overall usage, purgeable GB, local
  snapshots, and bounded per-directory `du` of the classic heavyweight
  directories (>=10 GB → WARN, >=5 GB → INFO). Each `du` has its own 8s
  timeout so one slow directory degrades to "unknown" instead of eating the
  whole report.
- **`wifi_quality` MCP tool** (`mac-wifi.sh`; PRD 0.4.0 item 9) — Wi-Fi
  link quality: RSSI (WARN < -70 dBm), noise, SNR (WARN < 15 dB), channel,
  transmit rate. SSID presence is reported as yes/no — network names are
  identifying and findings don't need them.
- **`triage` MCP tool** (PRD 0.4.0 item 6) — maps a symptom in plain
  language ("battery drains overnight", "Mac feels slow") to an ordered
  diagnostic tool plan. Deterministic keyword routing in
  `mac_diagnostics_mcp/triage.py`: 10 symptom families (slow, battery,
  sleep, crash, disk, backup, wifi, network, security, startup), first
  route to claim a tool wins, unknown symptoms fall back to
  `quick_health_check`. Runs nothing itself. Tests assert every route names
  a registered tool, so a renamed tool can't silently break routing.

### Changed
- `investigate_disk` disk-full findings now suggest `storage_breakdown`
  (the "full of what?" tool) instead of nothing.
- `triage` disk route leads with `storage_breakdown`; wifi keywords route
  to `wifi_quality` before `investigate_network`; new backup family routes
  to `backup_audit`.
- **Baselines & diffs** (PRD 0.4.0 item 5; design: docs/baselines-design.md).
  Every server-side run now records its findings to
  `~/.local/state/mac-diagnostics/<script>.jsonl` (XDG state home,
  `MAC_DIAG_STATE_DIR` override; dir 0700, files 0600; append-only, pruned
  at 100→50 records; failures never break a run). All read-only tools accept
  `compare_last: bool = False`; with a baseline present the result gains a
  `delta` key — `new` / `resolved` / `changed` (number-masked identity, so
  "92% full" → "96% full" diffs as *changed* with both values) /
  `status_change` / `params_mismatch`. Scripts are untouched: all state
  logic lives in `mac_diagnostics_mcp/state.py` and `runner.py`.
- `weekly_maintenance` prompt now calls `quick_health_check` with
  `compare_last=True` and reports changes first.

## [0.3.0] — 2026-11-20

### Added
- **Startup-items assessment** (PRD 0.3.0 item 4). `mac-startup-items.sh`
  gains `--assess`: a code-signing spot-check of third-party persistence
  items (unsigned binaries and temp-path programs → WARN; unsigned scripts
  → INFO). The MCP tool `investigate_startup_items(assess=True)` enables it
  by default; plain CLI runs skip it with a visible `SKIPPED:` line
  (`SKIP_FORCE_HINT` in `lib-findings.sh` lets a script name its own
  override flag). The check lives in the new shared `lib-assess.sh`, also
  used by `mac-security.sh`.
- **`security_audit` MCP tool** (`mac-security.sh`; PRD 0.3.0 item 3) — a
  read-only audit of macOS baseline security controls: FileVault (CRIT if
  off), SIP (CRIT if disabled), Gatekeeper, XProtect version, application
  firewall state/stealth, sharing services via listening TCP ports (SSH,
  VNC, ARD, AFP), account hygiene (automatic login, guest account,
  screensaver password, admin users), and a code-signing spot-check of
  third-party persistence items (unsigned binaries and temp-path programs
  get WARN with a suggestion to run `investigate_startup_items`; scripts
  like .sh are expected-unsigned INFO, not WARN). All checks are cheap
  (seconds, no `log show`), and every finding parses only normalized
  `KEY: value` report lines, never prose.
- **`security_review` workflow prompt** — chains `security_audit` →
  `investigate_startup_items` → `list_mcp_servers` with instructions to
  treat WARNs as configuration choices to confirm, not automatic problems.
- **Conditional-depth checks** (PRD 0.3.0 item 2). The expensive unified-log
  (`log show`) checks in `mac-sleep-investigate.sh` (4 checks),
  `mac-crashes.sh` (5 checks), and `mac-cpu-memory.sh` (2 checks) now run
  only when a cheap trigger fires — or when the caller passes `--deep`
  (exposed as `deep: bool = False` on the `investigate_sleep`,
  `investigate_crashes`, and `investigate_cpu_memory` MCP tools). Triggers:
  active sleep blocker / explicit `--until` window / >20 recent wakes
  (sleep); crash or panic reports on disk (crashes); memory free <30%, swap
  >1 GB, or active thermal throttling (cpu-memory). Skipped checks are never
  silent: each is listed as `SKIPPED: <check> (no trigger; use --deep to
  force)` in a report section, plus an INFO finding noting how many checks
  were skipped and how to force them.
- **Escalation hints in findings** (PRD 0.3.0 item 1). A finding can now carry
  a follow-up tool suggestion:
  `FINDING:WARN:disk: / is 92% full [suggest: investigate_disk(verbose=true)]`.
  `finding()` in `lib-findings.sh` takes an optional `--suggest "tool(args)"`
  first argument; `runner.extract_findings()` lifts it into a structured
  `suggestion` key on the finding dict (absent when there is no hint —
  backward compatible). Suggestions are hints, never obligations; the agent
  decides whether to follow them.
- Hints wired into the highest-value paths: every WARN/CRIT finding in
  `mac-quick-health.sh` now points at its deep-dive tool
  (`investigate_disk(verbose=true)`, `investigate_cpu_memory(since=1h)`,
  `investigate_network`, `investigate_crashes`, `investigate_sleep`);
  `mac-sleep-investigate.sh` sleep-blocker warnings suggest
  `investigate_battery`; the OOM/jetsam warning in `mac-crashes.sh` suggests
  `investigate_cpu_memory(since=1h)`.
- `tests/test_server.py::TestSuggestionHints` — scans all scripts and asserts
  every `--suggest` hint names a registered MCP tool, so a renamed or removed
  tool can't silently break the escalation chain.

## [0.2.0] — 2026-11-16

### Changed
- **Package renamed `mcp/` → `mac_diagnostics_mcp/`**, and the scripts moved
  inside it (`mac_diagnostics_mcp/scripts/`). The old `mcp` package shadowed
  the official `mcp` SDK whenever the repo root was on `sys.path`, breaking
  `fastmcp` imports (e.g. under pytest). The server is now a proper package
  with a console entry point: `mac-diagnostics-mcp`. Scripts ship inside the
  wheel, so `uvx mac-diagnostics-mcp` works without a repo checkout.
- **MCP tools return structured output.** Each tool now returns a dict with
  `status` (`ok`/`info`/`warn`/`crit`), a machine-readable `findings` list,
  `timed_out` / `truncated` flags, and the full prose `report` — agents can
  react to findings deterministically instead of parsing report text.
- **`--stdout` mode no longer writes report folders to `~/Desktop`.** Scripts
  default to a `mktemp -d` dir when invoked with `--stdout` (i.e. by the MCP
  server); the Desktop default only applies to interactive use, and `--out`
  still always wins. Progress chatter moved to stderr so tool output is just
  the report.
- `list_mcp_servers` / `mac-mcp-servers.sh` no longer exits early when the
  Claude Desktop config is missing, and now also detects MCP configs for
  Claude Code, Cursor, VS Code, and Windsurf.
- `CLAUDE.md` slimmed to a pointer; project guidance now lives in
  `AGENTS.md` (cross-agent standard).

### Added
- **Machine-readable findings.** Every report ends with a
  `Machine-readable findings` section (`FINDING:<SEVERITY>:<domain>: msg`,
  via `scripts/lib-findings.sh`), lifted into structured tool output by
  `runner.extract_findings()`.
- **MCP tool annotations**: all read-only tools carry
  `readOnlyHint=True, destructiveHint=False` so clients can auto-approve
  them; `update_node_packages` is annotated destructive.
- **Mutation guard**: `update_node_packages(apply=True)` is refused unless
  the server was started with `MAC_DIAG_ALLOW_MUTATIONS=1`.
- **MCP prompts**: `diagnose_slow_mac`, `investigate_sleep_issues`, and
  `weekly_maintenance` encode the multi-tool workflows.
- `tests/test_server.py` — in-process client tests covering tool
  registration, annotations, prompts, and the mutation guard.
- CI smoke job on macOS that actually runs every script with `--stdout` and
  asserts a report header and the findings section.

### Added
- **`diagnostic_history` MCP tool** — read-only inspection of stored JSONL
  baseline history (`state.py`) for multi-run trend analysis (list all
  recorded scripts or retrieve the last N runs for a tool/script).
- **Equal-citizen MCP client auditing (`mac-mcp-servers.sh`)** — deep path
  health checks and secret-arg redaction now cover Claude Code, Cursor, VS
  Code, and Windsurf configs alongside Claude Desktop, and a missing Claude
  Desktop config emits `INFO` (not `WARN`) when other clients are present.
- **Shared bash helpers** — `python_usable` and `check_npm_outdated` in
  `lib-common.sh`, plus `get_metric_int` / `get_metric_val` in
  `lib-findings.sh`.

### Fixed
- `investigate_sleep` (and every other MCP diagnostic tool) could hang for
  the full 4-minute client timeout with no result. Root causes:
  - `mcp/runner.py`'s own subprocess timeout was 240 s — identical to the
    MCP client's call timeout — leaving zero margin to actually return a
    result before the client gave up. Lowered to 90 s
    (`SCRIPT_TIMEOUT_SECS`), and the post-kill `communicate()` is now
    itself timeout-bounded so a hung grandchild process can't cause a
    second hang.
  - Every diagnostic script ran its ~10-14 checks (`pmset`, `log show`,
    etc.) sequentially, each individually bounded by `timeout`, but with
    no bound on the *sum* — worst case ran 3-9 minutes even though no
    single command ever hung. All eight scripts now run their checks
    concurrently (`run()` backgrounds each job, `collect_jobs` waits and
    reassembles the report in order), bounding total wall time to the
    slowest single check instead of their sum.
  - `mac-sleep-investigate.sh --until` produced a `log show --start/--end`
    call using the documented "YYYY-MM-DD HH:MM" format, which `log show`
    silently fails to parse (it requires seconds). Timestamps are now
    normalized to `HH:MM:SS` before being passed to `log show`.
  - Uncapped `log show` output (multi-MB on a busy log) could blow past
    the runner's 500 KB truncation cap before reaching the useful
    sections. Every check's output is now capped at 400 lines.

### Added
- `list_mcp_servers` MCP tool — audits all Claude Desktop MCP servers from
  `claude_desktop_config.json`: classifies each by type (python-venv / npx / uvx /
  docker / ssh), health-checks paths on disk, and lists env var key names with
  values redacted.
- `inspect_node_packages` MCP tool — full Node.js and Bun ecosystem audit:
  detects all Node installations (Homebrew, Claude Code/Hermes, others), lists
  global npm packages using the correct Homebrew prefix (bypassing Zed/tool
  prefix overrides), shows Bun global tools in `~/.bun/bin`, and reports
  available updates via `npm outdated -g`.
- `update_node_packages` MCP tool — shows or applies updates for global npm and
  Bun packages. Dry-run by default; `apply=True` runs `brew upgrade bun` and
  `npm update -g` with a before/after diff. `include_mcp_venvs=True` also audits
  (and optionally upgrades) `pip` packages in every Python venv MCP server.
- Three new diagnostic scripts: `scripts/mac-mcp-servers.sh`,
  `scripts/mac-node-packages.sh`, `scripts/mac-node-update.sh`.

## [0.1.0] — 2026-06-27

### Added
- Eight macOS diagnostic scripts: sleep, battery, CPU/memory, disk, network,
  crashes, startup items, quick health overview.
- FastMCP server (`mcp/server.py`) exposing all scripts as MCP tools with a
  240 s timeout and 500 KB output cap.
- Top-level `mac-sleep-investigate.sh` for backwards-compatible invocation.

[Unreleased]: https://github.com/docdyhr/mac-diagnostics/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/docdyhr/mac-diagnostics/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/docdyhr/mac-diagnostics/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/docdyhr/mac-diagnostics/releases/tag/v0.1.0
