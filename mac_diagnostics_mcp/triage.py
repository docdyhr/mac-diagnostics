"""Symptom → diagnostic-plan routing for the triage MCP tool.

Deterministic keyword routing: a symptom string maps to an ordered list of
tool calls. This centralizes "what should be checked for this complaint" in
one auditable place instead of scattering it across docstrings and prompts.
No ML, no heuristics that could silently drift — a word-boundary lookup table.
"""

import re
from typing import Any

from typing_extensions import TypedDict


class TriageStep(TypedDict):
    tool: str
    args: dict[str, Any]
    why: str


class TriageResult(TypedDict):
    symptom: str
    matched: list[str]
    plan: list[TriageStep]
    note: str


# Each entry: keywords (matched on word boundaries so "hotspot" never hits
# "hot" and "snapshots" never hits "nap"), then an ordered plan of
# (tool, args, why) steps. Order matters: cheapest/highest-signal first.
# Routes apply in list order and the first one to claim a tool places it, so a
# route for a specific cause goes before the generic route it overlaps with.
# Every tool named here must be a registered MCP tool — tests/test_server.py
# enforces this.
_BACKUP_KEYWORDS = (
    "backup",
    "backups",
    "time machine",
    "timemachine",
    "snapshot",
    "snapshots",
)

_ROUTES: list[tuple[tuple[str, ...], list[tuple[str, dict[str, Any], str]]]] = [
    (
        (
            "slow",
            "sluggish",
            "beachball",
            "spinning",
            "lag",
            "lagging",
            "frozen",
            "freeze",
            "freezing",
            "hot",
            "fan",
            "fans",
            "overheat",
            "overheating",
            "throttling",
        ),
        [
            ("quick_health_check", {}, "fast overview to find the pressured subsystem"),
            (
                "investigate_cpu_memory",
                {"since": "1h"},
                "CPU hogs, memory pressure, thermal throttling",
            ),
            (
                "investigate_disk",
                {"verbose": True},
                "a nearly-full boot volume slows everything",
            ),
            ("investigate_startup_items", {}, "too many background services"),
        ],
    ),
    (
        ("battery", "drain", "draining", "drained", "charge", "charging"),
        [
            ("investigate_battery", {}, "battery health and cycle count first"),
            (
                "investigate_sleep",
                {"since": "12h"},
                "wake events drain battery while lid is closed",
            ),
            ("quick_health_check", {}, "overall state in passing"),
        ],
    ),
    (
        ("sleep", "sleeping", "wake", "wakes", "waking", "woke", "nap", "insomnia"),
        [
            (
                "investigate_sleep",
                {"since": "12h"},
                "assertions and wake reasons in the window",
            ),
            ("investigate_battery", {}, "if the complaint includes overnight drain"),
        ],
    ),
    (
        (
            "crash",
            "crashes",
            "crashing",
            "crashed",
            "panic",
            "restarts",
            "shutdown",
            "hang",
            "hangs",
        ),
        [
            (
                "investigate_crashes",
                {"since": "24h"},
                "crash/panic reports, hangs, and OOM kills",
            ),
            (
                "investigate_cpu_memory",
                {"since": "1h"},
                "OOM kills follow memory pressure",
            ),
        ],
    ),
    # Before the generic disk route: "Time Machine snapshots filling disk"
    # names the cause, so backup_audit leads. This entry claims only that
    # tool; the disk route keeps its own steps and arguments, and the second
    # backup entry below adds investigate_disk for a backup-only symptom.
    (
        _BACKUP_KEYWORDS,
        [("backup_audit", {}, "destination, last-backup age, snapshot usage")],
    ),
    (
        ("disk", "storage", "full", "space"),
        [
            ("storage_breakdown", {}, "what is actually consuming the volume"),
            ("investigate_disk", {"verbose": True}, "SMART, free space, snapshots"),
        ],
    ),
    (
        _BACKUP_KEYWORDS,
        [("investigate_disk", {}, "backup destination lives on disk")],
    ),
    (
        ("wifi", "wi-fi", "signal", "rssi"),
        [
            ("wifi_quality", {}, "RSSI, noise, SNR, channel, transmit rate"),
            (
                "investigate_network",
                {},
                "link is fine but internet broken? connectivity next",
            ),
        ],
    ),
    (
        (
            "mail",
            "email",
            "e-mail",
            "imap",
            "smtp",
            "inbox",
            "connection doctor",
        ),
        [
            (
                "investigate_mail",
                {},
                "Mail's connection logs, port/TLS probes, local port blocks",
            ),
            (
                "check_network_addons",
                {},
                "network filters and stuck system extensions that block mail ports",
            ),
            ("investigate_network", {}, "general connectivity and DNS"),
        ],
    ),
    (
        (
            "little snitch",
            "lulu",
            "knockknock",
            "spoof",
            "spoofing",
            "tamper",
            "hijack",
            "mitm",
            "proxy",
            "dnscrypt",
            "extension",
            "extensions",
            "network filter",
        ),
        [
            ("investigate_network", {}, "DNS-tamper, proxy/PAC, and ARP checks"),
            (
                "check_network_addons",
                {},
                "third-party firewall, DNS proxy, Endpoint Security state, "
                "and stuck system extensions",
            ),
            ("security_audit", {}, "baseline system controls and persistence"),
        ],
    ),
    (
        ("network", "internet", "dns", "offline", "connection", "hotspot", "ethernet"),
        [
            ("investigate_network", {}, "connectivity, DNS, routing"),
            ("quick_health_check", {}, "rules out a wider system problem"),
        ],
    ),
    (
        ("security", "secure", "malware", "virus", "hacked", "suspicious", "firewall"),
        [
            ("security_audit", {}, "baseline controls and persistence spot-check"),
            ("investigate_startup_items", {}, "full launch-services picture"),
            ("list_mcp_servers", {}, "MCP configs are attack surface on a dev machine"),
        ],
    ),
    (
        ("startup", "login", "boot", "launch", "launchd"),
        [
            ("investigate_startup_items", {}, "agents, daemons, login items"),
            ("security_audit", {}, "unsigned or temp-path persistence items"),
        ],
    ),
    (
        ("update", "updates", "up to date", "upgrade", "patch"),
        [
            (
                "check_software_updates",
                {},
                "pending updates, auto-update settings, XProtect age",
            ),
            ("security_audit", {}, "pending security updates weaken the baseline"),
        ],
    ),
    (
        ("mcp", "claude desktop", "cursor"),
        [
            (
                "list_mcp_servers",
                {},
                "MCP server configs and path health across clients",
            ),
        ],
    ),
    (
        ("node", "nodejs", "npm", "bun"),
        [
            (
                "inspect_node_packages",
                {},
                "Node/Bun installations and outdated globals",
            ),
        ],
    ),
]

_COMPILED_ROUTES: list[
    tuple[list[tuple[str, re.Pattern[str]]], list[tuple[str, dict[str, Any], str]]]
] = [
    (
        [(kw, re.compile(rf"\b{re.escape(kw)}\b", re.IGNORECASE)) for kw in keywords],
        steps,
    )
    for keywords, steps in _ROUTES
]

_FALLBACK_NOTE = (
    "No symptom keyword matched. Start with quick_health_check and follow its "
    "findings. Known symptom families: slow, battery, sleep, crash, disk, "
    "backup, wifi, mail, network, addons/tamper, security, startup, update, mcp, "
    "node."
)


def triage_plan(symptom: str) -> TriageResult:
    """Map a symptom description to an ordered diagnostic tool plan."""
    plan: list[TriageStep] = []
    matched: list[str] = []
    for kw_patterns, steps in _COMPILED_ROUTES:
        hit = [kw for kw, pat in kw_patterns if pat.search(symptom)]
        if hit:
            matched.extend(hit)
            for tool, args, why in steps:
                # First route to claim a tool wins; later routes don't re-add it.
                if not any(step["tool"] == tool for step in plan):
                    plan.append({"tool": tool, "args": dict(args), "why": why})

    if not plan:
        return {
            "symptom": symptom,
            "matched": [],
            "plan": [
                {
                    "tool": "quick_health_check",
                    "args": {},
                    "why": "default starting point",
                }
            ],
            "note": _FALLBACK_NOTE,
        }

    lines = [
        f"{i}. {s['tool']}({s['args']}) — {s['why']}" for i, s in enumerate(plan, 1)
    ]
    return {
        "symptom": symptom,
        "matched": sorted(set(matched)),
        "plan": plan,
        "note": "Run the steps in order; stop when a finding explains the symptom.\n"
        + "\n".join(lines),
    }
