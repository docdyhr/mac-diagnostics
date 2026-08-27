# CLAUDE.md

## Project

`mac-diagnostics` — a set of macOS diagnostic bash scripts, plus a FastMCP
server that exposes them as MCP tools for Claude Desktop.

## Commands

Activate the venv first — the repo has its own `.venv`:

```bash
source .venv/bin/activate
```

| Task | Command |
|---|---|
| Tests | `pytest` |
| Lint | `ruff check mcp/` |
| Format check | `ruff format --check mcp/` |
| Shell syntax | `bash -n scripts/*.sh` |
| Shell lint | `shellcheck --shell=bash scripts/*.sh` |
| Run the MCP server | `python mcp/server.py` |

CI (`.github/workflows/ci.yml`) runs lint + shellcheck on ubuntu and pytest on
macOS. Pre-commit hooks are configured in `.pre-commit-config.yaml`.

## Architecture

Two layers, deliberately thin:

- `scripts/*.sh` — the actual diagnostics. Each script is standalone, takes
  `--stdout` plus optional flags, and prints a plain-text report. These do all
  the real work and can be run directly without Python.
- `mcp/runner.py` — `run_diagnostic(script_name, **kwargs)` shells out to a
  script. Converts Python kwargs to CLI flags (`include_mcp_venvs=True` →
  `--include-mcp-venvs`), drops `None`/`False` values.
- `mcp/server.py` — one `@mcp.tool()` function per script. Each is a docstring
  plus a single `run_diagnostic(...)` call; the docstring is what the MCP client
  sees, so keep it accurate and useful.

### Things to know

- **Bounded output and runtime are load-bearing.** `runner.py` caps scripts at
  `SCRIPT_TIMEOUT_SECS = 90` and output at `MAX_OUTPUT_BYTES = 500_000`. Both
  exist to stay under the MCP client's ~240s call timeout — a hung script
  otherwise hangs the whole Claude Desktop session. On timeout the runner
  returns the partial report rather than raising. Don't remove these bounds.
- **`sys.path.insert` in `server.py` is intentional**, so the server can run as
  `python mcp/server.py` and not only as a module. This is why `E402` is
  ignored in `pyproject.toml` — leave the `# noqa: E402` comments in place.
- **Adding a tool** means: write `scripts/mac-<thing>.sh` (support `--stdout`),
  add a `@mcp.tool()` wrapper in `server.py`, and update the tool table in
  `README.md`.
- Tests cover `runner.py` only (`tests/test_runner.py`); the shell scripts are
  checked by `bash -n` and shellcheck rather than by unit tests.
