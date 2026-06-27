import subprocess
from pathlib import Path

SCRIPTS_DIR = Path(__file__).parent.parent / "scripts"
MAX_OUTPUT_BYTES = 500_000


def run_diagnostic(script_name: str, **kwargs) -> str:
    script = SCRIPTS_DIR / script_name
    if not script.exists():
        raise FileNotFoundError(f"Script not found: {script}")

    cmd = [str(script), "--stdout"]
    for k, v in kwargs.items():
        if v is None or v is False:
            continue
        flag = f"--{k.replace('_', '-')}"
        if v is True:
            cmd.append(flag)
        else:
            cmd.extend([flag, str(v)])

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        out, err = proc.communicate(timeout=240)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        return (out or "") + "\n[TIMED OUT after 240s — partial report above]"

    if proc.returncode != 0:
        raise RuntimeError(f"Script exited with code {proc.returncode}:\n{err.strip()}")

    encoded = out.encode("utf-8", errors="replace")
    if len(encoded) > MAX_OUTPUT_BYTES:
        out = encoded[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
        out += "\n[OUTPUT TRUNCATED AT 500KB]"

    return out.strip()
