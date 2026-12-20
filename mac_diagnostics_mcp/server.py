import importlib.metadata
import os

from fastmcp import FastMCP

from mac_diagnostics_mcp.runner import (
    MUTATION_TIMEOUT_SECS,
    SCRIPT_TIMEOUT_SECS,
    DiagnosticResult,
    run_diagnostic_structured,
    validate_log_dir,
    validate_mail_hosts,
)
from mac_diagnostics_mcp.state import HistoryResult, get_history
from mac_diagnostics_mcp.triage import TriageResult, triage_plan

try:
    __version__ = importlib.metadata.version("mac-diagnostics-mcp")
except importlib.metadata.PackageNotFoundError:  # running from an uninstalled checkout
    __version__ = "0.0.0+unknown"

mcp = FastMCP(
    "mac-diagnostics",
    # Without this FastMCP reports its own version as serverInfo.version.
    version=__version__,
    instructions=(
        "Run macOS diagnostic scripts. Each tool returns a structured result: "
        "check `status` and `findings` first (deterministic, machine-readable); "
        "`checks` and `coverage` show which probes ran, were skipped, or returned "
        "unknown evidence (an `ok` check means collection ran, not that the domain "
        "is healthy; `unknown` means a probe ran but could not read its data). "
        "backup_audit and storage_breakdown also return `metrics`: their "
        "normalized values (destination, backup age, sizes), present even "
        "without the report. The full prose `report` is included for details "
        "(pass include_report=False "
        "during multi-tool sweeps to save context tokens, then re-run specific "
        "tools with include_report=True if prose detail is needed). Start with "
        "quick_health_check for an overview, or triage for plain-language symptoms. "
        "Every read-only diagnostic tool accepts compare_last=True to diff its "
        "findings against the previous run with the same parameters; a `delta` "
        "key is added when a baseline exists. All tools are read-only except "
        "update_node_packages with apply=True."
    ),
)

# Every diagnostic tool only reads system state — safe for agents to call
# without user confirmation.
READ_ONLY = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

# Read-only tools that also talk to outside hosts (ping/DNS/HTTPS to public
# endpoints, Apple's software-update catalog).
READ_ONLY_OPEN_WORLD = {**READ_ONLY, "openWorldHint": True}

# update_node_packages(apply=True) runs brew/npm/pip upgrades (and contacts
# public registries). Annotated so clients gate it behind user confirmation,
# and gated at runtime behind MAC_DIAG_ALLOW_MUTATIONS=1 as a second line of
# defense.
MUTATING = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "idempotentHint": True,
    "openWorldHint": True,
}

ALLOW_MUTATIONS_ENV = "MAC_DIAG_ALLOW_MUTATIONS"

_TOOL_TO_SCRIPT: dict[str, str] = {
    "quick_health_check": "mac-quick-health.sh",
    "investigate_sleep": "mac-sleep-investigate.sh",
    "investigate_cpu_memory": "mac-cpu-memory.sh",
    "investigate_disk": "mac-disk-health.sh",
    "investigate_network": "mac-network.sh",
    "check_network_addons": "mac-network-addons.sh",
    "investigate_mail": "mac-mail.sh",
    "investigate_crashes": "mac-crashes.sh",
    "investigate_battery": "mac-battery.sh",
    "investigate_startup_items": "mac-startup-items.sh",
    "security_audit": "mac-security.sh",
    "backup_audit": "mac-backup.sh",
    "storage_breakdown": "mac-storage.sh",
    "wifi_quality": "mac-wifi.sh",
    "check_software_updates": "mac-software-update.sh",
    "list_mcp_servers": "mac-mcp-servers.sh",
    "inspect_node_packages": "mac-node-packages.sh",
}


@mcp.tool(annotations=READ_ONLY)
def diagnostic_history(script: str | None = None, limit: int = 10) -> HistoryResult:
    """Inspect stored diagnostic baseline history for multi-run trend analysis.

    Reads the local JSONL state files written by previous tool runs (never runs
    system commands). Call with no arguments to list which diagnostics have
    recorded baselines; pass a tool name (e.g. "quick_health_check") or script
    name (e.g. "mac-disk-health.sh") to inspect the last `limit` runs in
    chronological order (oldest to newest).

    Args:
        script: Optional tool name or script name to inspect; omit to list all
            recorded baselines
        limit: Maximum number of recent runs to return (1-50, default 10)
    """
    return get_history(script=script, limit=limit, tool_to_script=_TOOL_TO_SCRIPT)


@mcp.tool(annotations=READ_ONLY)
def triage(symptom: str) -> TriageResult:
    """Map a symptom description to an ordered diagnostic tool plan.

    Deterministic word-boundary keyword routing ("slow", "battery", "sleep",
    "crash", "disk", "network", "security", "startup", ...) to the right
    sequence of tools. Call this first when the user describes a complaint in
    plain language, then follow the plan; stop when a finding explains the
    symptom. Runs nothing itself — it only returns the plan.

    Args:
        symptom: The user's complaint in their own words, e.g. "battery
            drains overnight" or "Mac feels slow and the fan spins up"
    """
    return triage_plan(symptom)


@mcp.tool(annotations=READ_ONLY_OPEN_WORLD)
def quick_health_check(
    compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Fast macOS health snapshot (CPU, memory, disk, network, sleep, battery).

    Completes in under 30 seconds. Run this first to find which area needs deeper
    investigation. Process listings contain executable names only, never argv.
    A failed ping is ICMP-only WARN with an investigate_network suggestion, not
    proof of a general outage.

    Args:
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-quick-health.sh",
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def investigate_sleep(
    since: str = "12h",
    until: str | None = None,
    verbose: bool = False,
    deep: bool = False,
    compare_last: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """Investigate why macOS did not sleep or is waking unexpectedly.
    Checks pmset assertions, power settings, wake reasons, and sleep-blocking processes.

    The expensive unified-log checks run only when a cheap trigger fires (active
    sleep blocker, explicit until window, many recent wakes), when a pmset
    reading the trigger needs could not be read, or deep=True; skipped checks
    are listed as SKIPPED lines in the report.

    Args:
        since: How far back to look — e.g. "12h", "24h", "2026-05-21 22:00"
        until: Optional end time — e.g. "2026-05-22 08:00"
        verbose: Include full pmset log (much larger output)
        deep: Force the expensive unified-log checks even without a trigger
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-sleep-investigate.sh",
        since=since,
        until=until,
        verbose=verbose,
        deep=deep,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def investigate_cpu_memory(
    since: str = "1h",
    deep: bool = False,
    compare_last: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """Diagnose high CPU usage, memory pressure, and swap activity.
    Collects top processes, vm_stat, memory pressure level, and thermal throttling
    events. Top-process listings contain executable names only, never argv.

    The expensive unified-log checks run only when a cheap trigger fires
    (memory pressure, swap in use, active thermal throttling) or deep=True;
    skipped checks are listed as SKIPPED lines in the report.

    Args:
        since: How far back to check unified log — e.g. "1h", "2h"
        deep: Force the expensive unified-log checks even without a trigger
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-cpu-memory.sh",
        since=since,
        deep=deep,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def investigate_disk(
    verbose: bool = False,
    compare_last: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """Check disk health (SMART status), free space on the boot data volume, and
    Time Machine state. For per-directory sizes use storage_breakdown.

    Args:
        verbose: Include detailed per-partition info for every disk node
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-disk-health.sh",
        verbose=verbose,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY_OPEN_WORLD)
def investigate_network(
    compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Test layered connectivity, DNS resolution, routing, and interface configuration.
    Classifies default interface/link/IP, ICMP, direct TCP 443, and HTTPS
    separately. ICMP loss alone is not a general outage: successful HTTPS
    overrides ping-only CRIT, failed curl requests are explicit, and general
    connectivity CRIT requires corroborating transport failure. Also runs
    nslookup and native DNS-tamper checks: cross-resolver answer comparison
    (default resolver vs 1.1.1.1 vs the macOS resolver stack), DHCP vs manual
    vs effective DNS config, /etc/hosts overrides, proxy/PAC detection,
    configuration profiles, ARP duplicate-MAC and gateway identity, and
    process-attributed connections (lsof). Native macOS tools only;
    third-party integrations (Little Snitch, KnockKnock) live in
    check_network_addons.

    Args:
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-network.sh",
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def check_network_addons(
    deep: bool = False,
    compare_last: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """Audit third-party network/security tool integrations (Little Snitch,
    KnockKnock, Netiquette, LuLu, DNSMonitor, Mac Monitor, eslogger,
    osquery, dnscrypt-proxy). Reports presence, versions, running state,
    Little Snitch network and Endpoint Security (BPF) extension states,
    Mac Monitor Security Extension state (live ES telemetry), Apple
    eslogger availability, and DNS-encryption path conflicts. Also warns
    about stuck system extensions: one waiting to uninstall on reboot, or
    one bundle loaded in two versions (an upgraded network filter whose old
    version lingers can block connections until the Mac restarts). Everything
    is read-only and feature-detected — absent tools are skipped
    explicitly, and root-gated data (Little Snitch CLI export, traffic
    log, eslogger/macmonitor capture) is reported with the manual sudo
    command instead. The KnockKnock persistence scan (~30s, needs Full
    Disk Access) and the osquery snapshot only run with deep=True. Use
    investigate_network for native macOS network checks.

    Args:
        deep: Also run KnockKnock persistence scan and osquery snapshot
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-network-addons.sh",
        deep=deep,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY_OPEN_WORLD)
def investigate_mail(
    hosts: list[str] | None = None,
    log_dir: str | None = None,
    probe: bool = True,
    compare_last: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """Diagnose why Apple Mail cannot reach its mail servers.

    Cross-checks three sources. (1) Mail's Connection Doctor logs: each
    host:port is classified never connected / TLS failed / login rejected /
    OK. (2) Active probes with hard timeouts: TCP to 993, 143, 587 and 465
    plus 443 as a control, TLS handshakes on 993/465 and STARTTLS on 587,
    and system DNS vs 1.1.1.1. (3) Local network filters: Little Snitch,
    LuLu, VPN, proxy and stuck system extensions, reported when connections
    fail. When two or more unrelated providers fail on one port while other
    ports work, the finding is CRIT "local block on port N" — a filter or
    firewall on this Mac or network, not the provider or DNS.

    Read-only: it never enables logging or changes Mail settings. Log
    content is never returned — only host names, ports, timestamps, counts
    and reply codes; the logs themselves hold credentials and mail. Without
    logs an INFO finding explains how to turn Connection Doctor logging on,
    and a run that checked no server at all (no hosts to probe, or probes
    off with no log entry for the hosts) ends in a WARN saying so and how
    to fix it — pass hosts to probe servers directly.
    The default log folder is inside Mail's app container, so the first call
    can raise a macOS privacy prompt. Probes run as nc/openssl: a per-app
    filter in alert mode may prompt for them, and with Little Snitch or LuLu
    active a block that only the probes see is WARN, not CRIT. A block seen
    only in a log older than a day is WARN as well.

    Args:
        hosts: Mail servers to check, as "host" or "host:port" (at most 8).
            Default: the hosts named by the log files
        log_dir: Folder holding Mail connection logs. Default: Mail's
            Connection Doctor log folder
        probe: Run the active port, TLS and DNS probes (set False to analyse
            the logs only, contacting no outside host)
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-mail.sh",
        hosts=validate_mail_hosts(hosts),
        log_dir=validate_log_dir(log_dir),
        no_probe=not probe,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def investigate_crashes(
    since: str = "24h",
    deep: bool = False,
    compare_last: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """Collect recent app crash logs, system panics, OOM kills, and watchdog
    terminations, plus crash/hang trend analysis over the since window.

    A cheap file scan always runs: per-app crash counts (an app crashing
    >=3 times in the window is a WARN repeat offender), kernel panics
    (CRIT only inside the window), JetsamEvent memory-pressure kill files
    as OOM evidence, and Microstackshots hang reports. Modern .ips/.diag
    formats count alongside legacy .crash/.panic. The expensive unified-log
    checks run only when crash/panic reports exist on disk or deep=True;
    skipped checks are listed as SKIPPED lines in the report.

    Args:
        since: How far back to look — e.g. "24h", "48h", "2026-05-21 10:00"
        deep: Force the expensive unified-log checks even without a trigger
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-crashes.sh",
        since=since,
        deep=deep,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def investigate_battery(
    compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Check battery health, cycle count, current charge state, and charging history.
    Reports desktop-Mac status explicitly when no battery is present.

    Args:
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-battery.sh",
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def investigate_startup_items(
    assess: bool = True,
    login_items: bool = False,
    compare_last: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """List launch agents and launch daemons (and, on request, login items).
    Identifies third-party services loaded at startup that may affect performance or
    privacy. Login items need login_items=True because querying System Events
    raises a macOS Automation permission prompt.

    Args:
        assess: Also spot-check third-party persistence items for unsigned/ad-hoc
            binaries, interpreter-wrapped payloads, and temp-path programs
            (default: True). Set False for a faster, inventory-only listing.
        login_items: Also list login items via System Events. Off by default:
            the first call raises a macOS Automation permission prompt
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-startup-items.sh",
        assess=assess,
        login_items=login_items,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def security_audit(
    compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Audit macOS security posture — read-only snapshot of built-in controls.

    Checks FileVault, SIP, Gatekeeper, XProtect version (the active copy
    XProtect scans with; WARN when Software Update's legacy bundle is
    newer, i.e. iCloud has not delivered that version yet), application
    firewall (state/stealth), sharing services via system-wide listening TCP ports (SSH,
    VNC, ARD, SMB, AFP, plus wildcard listeners), account hygiene (automatic
    login, guest account, screensaver password, admin users), and spot-checks
    third-party persistence items for unsigned/ad-hoc binaries, interpreter
    wrappers, and temp-path programs. Not a malware scanner — a baseline-controls
    audit. Follow up startup warnings with investigate_startup_items.

    Args:
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-security.sh",
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def backup_audit(
    deep: bool = False, compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Audit Time Machine configuration and backup freshness without overclaiming.

    Checks destination configuration, automatic backups, latest backup age
    (WARN >3 days, CRIT >7 days), whether a backup is running, local snapshots,
    currently mounted destination reachability/free space, and presence of
    common third-party backup products. No mount or server login is attempted.
    Missing Time Machine configuration never means every backup method is absent.
    Product presence is installation evidence only, not proof of configuration
    or freshness; latestbackup metadata does not prove a restore works.
    "No destination" is tmutil's own answer and is reported as such (CRIT, or
    WARN beside third-party backup software); it becomes "could not be
    determined" (WARN) only when tmutil also returns a latest-backup path.
    tmutil's "Failed to mount backup destination" is not such a
    contradiction: it prints that with no destination configured too.

    The normalized values (destination, reachability, free space, last backup
    and its age, automatic backups, local snapshots, restoreability) are also
    returned as `metrics`, so include_report=False loses none of them.

    Args:
        deep: Force a bounded 24-hour backupd failure-event scan; otherwise it
            runs only when a destination is configured and the backup evidence
            is stale, missing, unmounted, or unreadable. With no destination
            configured the scan is skipped and the skip says so
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-backup.sh",
        deep=deep,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def storage_breakdown(
    deep: bool = False,
    compare_last: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """Break down what is consuming the boot data volume.

    Overall usage of the data volume, local Time Machine snapshots, the
    size of the usual heavyweight directories (Xcode DerivedData,
    CoreSimulator, Docker, iOS backups, Downloads, caches), and the top
    level of the home folder, largest first. Sizes are decimal GB, as Finder
    shows them. Directories are sized in parallel under one time budget
    (about 45s, 60s with deep=True); one that does not finish is reported as
    not sized, with a CHECK:UNKNOWN line. A directory on another volume's
    mount point is named and skipped, not walked. A closing finding
    says how much of the used space the sized directories account for, and
    `metrics` carries the same figures. App containers and the
    privacy-protected home folders (Desktop, Documents, Library, Movies,
    Music, Pictures, the Trash) are only measured with deep=True, because
    reading them can raise macOS privacy prompts.
    Follow-up for "the disk is full — of what?" after investigate_disk.

    Args:
        deep: Also size app containers and the privacy-protected home
            folders, with longer timeouts (may trigger privacy prompts)
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-storage.sh",
        deep=deep,
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def wifi_quality(
    compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Measure Wi-Fi link quality: RSSI, noise, SNR, channel, transmit rate.

    Complements investigate_network (which tests connectivity, not signal
    quality). RSSI >= -60 dBm is strong, < -70 is weak; SNR < 15 dB means
    interference. The SSID is not reported — network names are identifying.

    Args:
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-wifi.sh",
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY_OPEN_WORLD)
def check_software_updates(
    compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Check macOS software-update status: pending updates and auto-update settings.

    Runs softwareupdate -l (can take up to a minute — it contacts Apple's
    servers) plus instant reads of automatic-update preferences and XProtect
    definition age. Pending updates with Security/Safari in the label are
    CRIT, other pending updates WARN. Also warns when automatic checking or
    critical-update installation is disabled, XProtect is >14 days old, or
    the active XProtect copy is older than Software Update's legacy bundle.
    Never installs anything.

    Args:
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-software-update.sh",
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY)
def list_mcp_servers(
    compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Audit MCP server configs across AI clients.

    Deep-audits Claude Desktop (claude_desktop_config.json): name, type
    (python-venv / python / npx / uvx / docker / ssh / node / remote /
    other), command and script path health, and its arguments (the first 24
    are listed, up to 200 are checked). An argument is shown only when its
    shape is plainly harmless (a flag name, a short number, a path, a
    $VARIABLE, a URL's host and plain path, ordinary words); anything else
    is hidden, and so is what follows a secret-named option. What looks like
    a credential in an argument, the command field or a url is reported by
    position (`args[2]`) and kind, not by value. Env var and header NAMES
    are shown — values are never read out. Limits: a value made only of
    ordinary-looking words (which includes an all-letters password), given
    as a bare argument or after an option whose name does not name a
    secret, cannot be told from a harmless word and is printed; at most 300
    servers per client are audited.

    Also covered: installed Claude Desktop extensions (version, enabled
    state, entry point on disk), each Desktop server's last launch as
    recorded in Claude Desktop's own logs (started / exited unexpectedly /
    unconfirmed — status lines only, no log text), and the server configs of
    Claude Code, Cursor, VS Code, and Windsurf. The logs describe Claude
    Desktop's launches: another client may load a different set of servers.

    `checks` holds one entry per server, extension, client and runtime; a
    server marked `disabled` is skipped, not called broken. Servers and
    extensions (the first 60) also get an INFO finding with a config
    fingerprint of what the report shows (command, arguments, env and
    header names, url — never a hidden value), so compare_last=True shows
    one that was added, removed or reconfigured.

    Args:
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-mcp-servers.sh",
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=READ_ONLY_OPEN_WORLD)
def inspect_node_packages(
    compare_last: bool = False, include_report: bool = True
) -> DiagnosticResult:
    """Audit the Node.js and Bun ecosystem: versions, global packages, and updates.

    Detects all Node installations (Claude Code/Hermes, Homebrew on Apple
    Silicon or Intel, nvm/fnm/volta), reports npm global packages per
    installation, Bun global tools in ~/.bun/bin, and which packages have
    updates available.

    Args:
        compare_last: Diff findings against the previous run with the same parameters
        include_report: Include the full prose report (set False for low-token sweeps)
    """
    return run_diagnostic_structured(
        "mac-node-packages.sh",
        compare_last=compare_last,
        include_report=include_report,
    )


@mcp.tool(annotations=MUTATING)
def update_node_packages(
    apply: bool = False,
    include_mcp_venvs: bool = False,
    include_report: bool = True,
) -> DiagnosticResult:
    """Show or apply updates for global Node.js and Bun packages.

    Default (dry-run): reports what npm outdated -g shows. No changes made.
    apply=True: runs brew upgrade bun and npm update -g (Homebrew prefix only).
    include_mcp_venvs=True: also audits Python MCP server venvs for pip updates,
    and upgrades them when apply=True.

    Mutating calls (apply=True) additionally require the server to be started
    with the environment variable MAC_DIAG_ALLOW_MUTATIONS=1; otherwise the
    request is refused. This keeps a prompt-injected or over-eager agent from
    modifying the system.

    Args:
        apply: If True, actually run update commands (default: dry-run only)
        include_mcp_venvs: If True, also audit Python venv MCP servers for pip updates
        include_report: Include the full prose report
    """
    if apply and os.environ.get(ALLOW_MUTATIONS_ENV) != "1":
        return {
            "script": "mac-node-update.sh",
            "status": "refused",
            "timed_out": False,
            "truncated": False,
            "failed": False,
            "findings": [
                {
                    "severity": "WARN",
                    "domain": "security",
                    "detail": (
                        "apply=True refused: server was started without "
                        f"{ALLOW_MUTATIONS_ENV}=1"
                    ),
                }
            ],
            "checks": [],
            "coverage": {"total": 0, "ok": 0, "issue": 0, "unknown": 0, "skipped": 0},
            "report": (
                "REFUSED: apply=True would modify the system (brew/npm/pip "
                f"upgrades), but this server was started without "
                f"{ALLOW_MUTATIONS_ENV}=1.\nAsk the user to confirm the "
                "updates, then have them restart the server with "
                f"{ALLOW_MUTATIONS_ENV}=1, or re-run with apply=False for a "
                "dry-run report."
            )
            if include_report
            else "",
        }
    return run_diagnostic_structured(
        "mac-node-update.sh",
        apply=apply,
        include_mcp_venvs=include_mcp_venvs,
        include_report=include_report,
        _record_state=False,
        _timeout=MUTATION_TIMEOUT_SECS if apply else SCRIPT_TIMEOUT_SECS,
    )


@mcp.prompt()
def diagnose_slow_mac() -> str:
    """Guided workflow: figure out why a Mac feels slow."""
    return (
        "The user says their Mac is slow. Work through this sequence:\n"
        "1. Call quick_health_check and read its `findings` first — note any "
        "WARN or CRIT entries.\n"
        "2. Follow up on whatever it flags: investigate_cpu_memory for memory "
        "pressure, swap, or thermal throttling; investigate_disk for a nearly "
        "full boot volume; investigate_startup_items for too many background "
        "services.\n"
        "3. Summarize as: root cause (with the finding that proves it), "
        "contributing factors, and one concrete fix per item. Cite specific "
        "numbers from the reports — do not give generic advice."
    )


@mcp.prompt()
def investigate_sleep_issues() -> str:
    """Guided workflow: Mac won't sleep, or wakes up on its own."""
    return (
        "The user has sleep/wake problems. Work through this sequence:\n"
        "1. Call investigate_sleep (default 12h window; widen with `since` if "
        "the user mentions a longer period).\n"
        "2. Check the findings for active PreventUserIdleSystemSleep / "
        "PreventSystemSleep assertions, then look in the report's pmset "
        "assertions section for WHICH process holds them.\n"
        "3. Correlate wake-reason events with the wake times the user reports. "
        "XDCI/USB reasons point at peripherals; ARPT/WiFi at network wakes; "
        "RTC at scheduled events.\n"
        "4. Recommend the minimal fix per blocker (quit the app, disable Power "
        "Nap, disconnect the device) — not a blanket pmset reset."
    )


@mcp.prompt()
def weekly_maintenance() -> str:
    """Guided workflow: routine developer-machine upkeep."""
    return (
        "Do a weekly maintenance pass:\n"
        "1. Call quick_health_check with compare_last=True for overall state — "
        "the `delta` shows what changed since the last run; report changes "
        "first, then the static picture.\n"
        "2. Call inspect_node_packages to see outdated npm/Bun tooling.\n"
        "3. Call list_mcp_servers to catch broken MCP server configs.\n"
        "4. If updates are available, ASK THE USER before calling "
        "update_node_packages with apply=true — it mutates the system and "
        "requires the server to allow mutations.\n"
        "5. Report a short summary: what's healthy, what needs attention, "
        "what the user decided about updates."
    )


@mcp.prompt()
def security_review() -> str:
    """Guided workflow: baseline security review of this Mac."""
    return (
        "Do a baseline security review:\n"
        "1. Call security_audit and read its `findings` first — CRIT items "
        "(FileVault off, SIP disabled) are the headline; WARN items are "
        "configuration choices to confirm with the user, not necessarily "
        "problems.\n"
        "2. Follow up on startup warnings (unsigned, ad-hoc, or temp-path "
        "persistence items) with investigate_startup_items to see the full "
        "launch services picture and identify what each item belongs to.\n"
        "3. Call list_mcp_servers — MCP configs are part of the attack surface "
        "on a developer machine; flag any with broken paths.\n"
        "4. Summarize as: baseline protections (on/off), exposure the user "
        "should confirm (listening services, autologin, guest account), and "
        "persistence items worth a closer look. Every claim must cite a "
        "finding — do not speculate beyond the data."
    )


@mcp.prompt()
def pre_travel_check() -> str:
    """Guided workflow: is this Mac ready to leave the house?"""
    return (
        "The user is about to travel with this Mac. Work through this "
        "sequence:\n"
        "1. Call backup_audit — a fresh Time Machine backup is the safety "
        "net if the machine is lost, stolen, or damaged on the road. A "
        "missing or stale backup is the single most important pre-travel "
        "finding.\n"
        "2. Call security_audit — travel raises theft exposure: FileVault "
        "must be on, automatic login off, guest account off, firewall on "
        "for untrusted networks.\n"
        "3. Call check_software_updates — pending security/Safari updates "
        "(CRIT) should be installed BEFORE connecting to hotel/cafe "
        "networks, not after.\n"
        "4. Call investigate_battery — health and cycle count decide what "
        "to pack (charger, power bank).\n"
        "5. Call storage_breakdown if free space is tight — offline files "
        "and travel photos need headroom.\n"
        "6. Summarize as a go / fix-before-you-go list: one line per area, "
        "blockers first, every line citing the finding behind it. Do not "
        "speculate beyond the data."
    )


def main() -> None:
    """Console-script entry point (mac-diagnostics-mcp)."""
    mcp.run()


if __name__ == "__main__":
    main()
