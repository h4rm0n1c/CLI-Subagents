"""Codex PreToolUse hook for inspect workers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys


def _request(*args, **kwargs):
    # Codex invokes hooks with `python -I`, which intentionally drops site and
    # working-directory paths. The installed package may be in a pipx venv.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from cli_subagents.sandbox.integrations.inspect_command import request
    return request(*args, **kwargs)


def _host_cwd(job_id: str, cwd: str) -> str:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from cli_subagents.sandbox.integrations.inspect_command import host_cwd
    return host_cwd(job_id, cwd)


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": "Inspect job: " + reason}}


def handle(payload: dict, job_id: str) -> dict | None:
    name = payload.get("tool_name")
    tool = payload.get("tool_input")
    tool = tool if isinstance(tool, dict) else {}
    if name == "Bash":
        line = tool.get("command")
        if not isinstance(line, str) or not line.strip():
            return _deny("shell command is missing")
        cwd = str(tool.get("cwd") or tool.get("workdir") or payload.get("cwd") or os.getcwd())
        try:
            translated_cwd = _host_cwd(job_id, cwd)
            wrapped = _request(job_id, line, cwd, dict(os.environ), 0)
        except Exception as exc:
            return _deny(str(exc)[:500])
        updated = {**tool, "command": wrapped}
        cwd_fields = [key for key in ("cwd", "workdir") if key in tool]
        codex_cwd = cwd if _is_sandbox_scratch(cwd) else translated_cwd
        for key in cwd_fields:
            updated[key] = codex_cwd
        if not cwd_fields:
            updated["cwd"] = codex_cwd
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",
                                       "updatedInput": updated}}
    if isinstance(name, str) and name.startswith("mcp__csa_parent__"):
        return None
    return _deny("only sandboxed Bash commands and the parent channel are enabled")


def _is_sandbox_scratch(cwd: str) -> bool:
    try:
        Path(cwd).relative_to(Path("/tmp/csa-work"))
    except ValueError:
        return False
    return True


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            raise ValueError("invalid hook input")
        output = handle(payload, sys.argv[1])
    except Exception:
        output = _deny("hook validation failed")
    if output:
        print(json.dumps(output))
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    raise SystemExit(main())
