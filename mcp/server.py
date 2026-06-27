import sys
from pathlib import Path

# Allow running as a script (python mcp/server.py) rather than only as a module
sys.path.insert(0, str(Path(__file__).parent))

from fastmcp import FastMCP  # noqa: E402
from runner import run_diagnostic  # type: ignore[import-not-found]  # noqa: E402

mcp = FastMCP(
    "mac-diagnostics",
    instructions=(
        "Run macOS diagnostic scripts and return full text reports. "
        "Each tool investigates a specific domain. Start with quick_health_check "
        "for an overview, then call focused tools for deeper investigation."
    ),
)


@mcp.tool()
def quick_health_check() -> str:
    """Fast macOS health snapshot (CPU, memory, disk, network, sleep, battery).

    Completes in under 30 seconds. Run this first to find which area needs deeper
    investigation.
    """
    return run_diagnostic("mac-quick-health.sh")


@mcp.tool()
def investigate_sleep(
    since: str = "12h", until: str | None = None, verbose: bool = False
) -> str:
    """Investigate why macOS did not sleep or is waking unexpectedly.
    Checks pmset assertions, power settings, wake reasons, and sleep-blocking processes.

    Args:
        since: How far back to look — e.g. "12h", "24h", "2026-05-21 22:00"
        until: Optional end time — e.g. "2026-05-22 08:00"
        verbose: Include full pmset log (much larger output)
    """
    return run_diagnostic(
        "mac-sleep-investigate.sh", since=since, until=until, verbose=verbose
    )


@mcp.tool()
def investigate_cpu_memory(since: str = "1h") -> str:
    """Diagnose high CPU usage, memory pressure, and swap activity.
    Collects top processes, vm_stat, memory pressure level, and thermal throttling
    events.

    Args:
        since: How far back to check unified log — e.g. "1h", "2h"
    """
    return run_diagnostic("mac-cpu-memory.sh", since=since)


@mcp.tool()
def investigate_disk(verbose: bool = False) -> str:
    """Check disk health (SMART status), free space, storage breakdown, and Time Machine
    state.

    Args:
        verbose: Include detailed per-partition info for every disk node
    """
    return run_diagnostic("mac-disk-health.sh", verbose=verbose)


@mcp.tool()
def investigate_network() -> str:
    """Test network connectivity, DNS resolution, routing, and interface configuration.
    Runs ping tests, nslookup, and an HTTP latency check to apple.com."""
    return run_diagnostic("mac-network.sh")


@mcp.tool()
def investigate_crashes(since: str = "24h") -> str:
    """Collect recent app crash logs, system panics, OOM kills, and watchdog
    terminations.

    Args:
        since: How far back to look — e.g. "24h", "48h", "2026-05-21 10:00"
    """
    return run_diagnostic("mac-crashes.sh", since=since)


@mcp.tool()
def investigate_battery() -> str:
    """Check battery health, cycle count, current charge state, and charging history.
    MacBook only — returns minimal output on desktop Macs."""
    return run_diagnostic("mac-battery.sh")


@mcp.tool()
def investigate_startup_items() -> str:
    """List all launch agents, launch daemons, and login items.
    Identifies third-party services loaded at startup that may affect performance or
    privacy.
    """
    return run_diagnostic("mac-startup-items.sh")


if __name__ == "__main__":
    mcp.run()
