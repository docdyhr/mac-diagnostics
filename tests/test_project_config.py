"""Project-config invariants that would otherwise drift silently."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_ruff_pin_matches_pre_commit_rev():
    """The dev extra and the pre-commit hook must run the same ruff, or a
    bump in one place lints differently from the other."""
    dev = _pyproject()["project"]["optional-dependencies"]["dev"]
    pins = [d for d in dev if d.startswith("ruff")]
    assert len(pins) == 1 and pins[0].startswith("ruff=="), pins
    version = pins[0].split("==", 1)[1]

    pre_commit = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    m = re.search(r"ruff-pre-commit\s*\n\s*rev:\s*v?([0-9.]+)", pre_commit)
    assert m, "ruff-pre-commit rev not found"
    assert m.group(1) == version


def test_fastmcp_is_bounded_to_a_tested_major():
    deps = _pyproject()["project"]["dependencies"]
    fastmcp = next(d for d in deps if d.startswith("fastmcp"))
    assert re.fullmatch(r"fastmcp>=3\.4\.10,<5", fastmcp), (
        f"fastmcp bound changed unexpectedly (verify major compatibility): {fastmcp}"
    )


def test_joserfc_floor_excludes_known_vulnerabilities():
    deps = _pyproject()["project"]["dependencies"]
    joserfc = next(d for d in deps if d.startswith("joserfc"))
    assert joserfc == "joserfc>=1.7.6"


def test_pre_commit_includes_shellcheck():
    pre_commit = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    assert "id: shellcheck" in pre_commit


def test_workflow_actions_are_pinned_to_commit_shas():
    pattern = re.compile(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)", re.MULTILINE)
    for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        for ref in pattern.findall(wf.read_text(encoding="utf-8")):
            if ref.startswith("./"):
                continue
            # Reusable workflows from the owner's own org are versioned there.
            if ref.startswith("docdyhr/"):
                continue
            _, _, rev = ref.partition("@")
            assert re.fullmatch(r"[0-9a-f]{40}", rev), (
                f"{wf.name}: {ref} is not SHA-pinned"
            )
