"""Every script, and every shell a script starts, is the system /bin/bash.

Seen on macOS 27.3 (PR #49): a command gets no ARP entries and no TCP socket
rows when one of its ancestor processes is an ad-hoc-signed program, and
Homebrew's bash is one. The scripts found `bash` through PATH (an
`env bash` first line and every `bash -c` probe), so with Homebrew first on
PATH the ARP and listening-port checks were `unknown` even for a script
started as `/bin/bash script.sh`. /bin/bash is Apple-signed and on every Mac;
the scripts already had to run under its bash 3.2 (a GUI host's PATH has no
Homebrew).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mac_diagnostics_mcp.runner import (
    SCRIPTS_DIR,
    _build_env,
    _run_diagnostic_raw,
    run_diagnostic,
)

SCRIPTS = sorted(SCRIPTS_DIR.glob("*.sh"))
# A shell started by name: `bash -c ...`, `bash -ec ...`, `bash "$file"`,
# `bash $file`, `bash ./x.sh`, `bash ~/x`, `bash < file`, `"bash" -c`, and
# `bash \` with its arguments on the next line. Prose ("Homebrew's bash
# when", "bash 3.2") does not match: a word or digit follows the space.
BASH_BY_NAME = re.compile(
    r"""(?<![\w/.-])["']?bash["']?[ \t]+(-[A-Za-z]|["'$~./<]|\\$)"""
)


def test_scripts_are_found():
    assert len(SCRIPTS) >= 20


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_first_line_is_system_bash(script: Path):
    # split, not splitlines: a CRLF first line must not pass.
    first = script.read_text(encoding="utf-8").split("\n")[0]
    assert first == "#!/bin/bash", first


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_no_script_starts_bash_by_name(script: Path):
    hits = []
    for n, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        if BASH_BY_NAME.search(line):
            hits.append(f"{script.name}:{n}: {line.strip()}")
    assert not hits, "\n".join(hits)


def test_pattern_finds_each_form_it_is_meant_to():
    for line in (
        "  bash -c 'echo'",
        'run "x" bash -c "$CMD"',
        'run "x" bash "$SELF" --probe',
        "  out=$(bash -c 'id')",
        'run_with_timeout 8 bash -c "$THERMAL_STATE_CMD"',
        "  bash -ec 'set -o pipefail'",
        "  bash ./probe.sh",
        "  bash ~/probe.sh",
        "  bash < probe.sh",
        '  "bash" -c true',
        "  run x bash \\",
    ):
        assert BASH_BY_NAME.search(line), line
    for line in (
        "  /bin/bash -c 'echo'",
        'run "x" /bin/bash "$SELF"',
        "   program (a Homebrew bash first on PATH, or a terminal",
        "echo 'bash 3.2 is enough'",
        "      Homebrew's bash when it starts this script, or a terminal",
    ):
        assert not BASH_BY_NAME.search(line), line


def test_runner_starts_the_script_with_system_bash():
    captured = []

    def fake_popen(cmd, **_):
        captured.append(cmd)
        raise FileNotFoundError("intentional stop")

    with patch("mac_diagnostics_mcp.runner.subprocess.Popen", side_effect=fake_popen):
        with pytest.raises(FileNotFoundError, match="intentional stop"):
            run_diagnostic("mac-battery.sh")
    cmd = captured[0]
    assert cmd[0] == "/bin/bash"
    assert cmd[1] == str(SCRIPTS_DIR / "mac-battery.sh")
    assert cmd[2] == "--stdout"


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS scripts")
@pytest.mark.parametrize(
    ("script", "kwargs"),
    [
        # `bash -c` probes, started by the runner.
        ("mac-battery.sh", {}),
        # lib-assess.sh started as a file (`/bin/bash "$SCRIPT_DIR/..."`):
        # only with assess=True.
        ("mac-startup-items.sh", {"assess": True}),
    ],
)
def test_a_bash_first_on_path_is_never_started(script, kwargs, tmp_path, monkeypatch):
    """A `bash` first on PATH, as Homebrew's is, records every start."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "bash-starts.log"
    stub = bindir / "bash"
    stub.write_text(
        f'#!/bin/sh\necho "$*" >> "{log}"\nexec /bin/bash "$@"\n', encoding="utf-8"
    )
    stub.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("MAC_DIAG_LAUNCH_DIRS", f"user:{home}/Library/LaunchAgents")
    monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path / "state"))
    # Positive control: in the runner's environment, `bash` by name is the stub.
    subprocess.run(["bash", "-c", "true"], env=_build_env(), check=True)
    assert log.exists(), "the recording bash is not first on PATH"
    log.unlink()
    report, timed_out, _, failed = _run_diagnostic_raw(script, **kwargs)
    assert not timed_out and not failed, report[-2000:]
    assert "Machine-readable findings" in report
    if kwargs.get("assess"):
        assert "CHECK:OK:run_persistence_items_code_signing_spot_check" in report
    assert not log.exists(), log.read_text(encoding="utf-8")[:2000]
