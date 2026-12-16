"""Claude worker hook for inspect jobs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import sys

from cli_subagents.sandbox.integrations.inspect_command import request


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": "Inspect job: " + reason}}


def _secret(path: str, token_file: str, denied: list[str] | None = None) -> bool:
    from cli_subagents.agy_review.paths import HOME_SECRETS, SECRET_DIRS, secret_reason
    try:
        target = Path(path).expanduser().resolve()
    except (OSError, RuntimeError):
        target = Path(path).expanduser().absolute()
    home = Path.home().resolve()
    roots = [home / item for item in (*HOME_SECRETS, *SECRET_DIRS, ".claude", ".codex", ".gemini",
             ".cli-subagents", ".config/opencode", ".local/share/opencode", ".local/share/keyrings")]
    # Launcher requests contain the pre-sandbox environment and must never be
    # exposed through Claude's host-side Read tool, even with a custom CSA home.
    from cli_subagents.config import jobs_dir
    roots.append(jobs_dir())
    roots.extend(Path(item).expanduser().absolute() for item in (denied or []))
    if token_file:
        roots.append(Path(token_file).expanduser().absolute())
    if any(target == item or item in target.parents or target in item.parents for item in roots):
        return True
    if secret_reason(str(target), [str(home)]):
        return True
    if target.is_dir():
        count = 0
        for folder, dirs, files in os.walk(target, followlinks=False):
            dirs[:] = [name for name in dirs if not (Path(folder) / name).is_symlink()]
            for name in [*dirs, *files]:
                count += 1
                if count > 20000:
                    return True
                candidate = str(Path(folder) / name)
                if secret_reason(candidate, [str(home)]) or (token_file and Path(candidate) == Path(token_file)):
                    return True
    return False


def handle(payload: dict, job_id: str) -> dict | None:
    tool = payload.get("tool_name")
    value = payload.get("tool_input")
    value = value if isinstance(value, dict) else {}
    baseline = json.loads((Path(__import__("cli_subagents.config", fromlist=["jobs_dir"]).jobs_dir()) / job_id /
                           "inspect-policy.json").read_text(encoding="utf-8"))
    token_file = baseline.get("token_file", "")
    denied = baseline.get("policy", {}).get("denied", [])
    if tool in {"Edit", "Write", "MultiEdit", "NotebookEdit"}:
        return _deny("host file-edit tools are disabled")
    if tool in {"Read", "Grep", "Glob", "LS"}:
        paths = [value.get(key) for key in ("file_path", "path", "pattern", "glob", "SearchPath")
                 if isinstance(value.get(key), str)]
        if any(_secret(path, token_file, denied) for path in paths):
            return _deny("host file reads cannot access credential or secret paths")
        return None
    if tool == "Bash":
        line = value.get("command")
        cwd = payload.get("cwd") or os.getcwd()
        if not isinstance(line, str) or not line.strip():
            return _deny("shell command is missing")
        try:
            wrapped = request(job_id, line, str(value.get("cwd") or cwd), dict(os.environ),
                              float(value.get("timeout", 0) or 0) / 1000)
        except Exception as exc:
            return _deny(str(exc)[:500])
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": {**value, "command": wrapped}}}
    if tool in {"Monitor", "PowerShell", "Terminal", "LocalShell"}:
        return _deny("this shell route cannot be wrapped by the inspect launcher")
    return None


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
