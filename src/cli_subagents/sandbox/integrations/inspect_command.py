"""Shared request construction for Linux inspect worker hooks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import re
import shlex
from typing import Any

from cli_subagents.config import jobs_dir
from cli_subagents.fsutil import make_private_dir, python_executable, write_json
from cli_subagents.sandbox.model import Command, Network, Policy, PolicyError


def safe_environment(env: dict[str, str]) -> dict[str, str]:
    allowed = {}
    for key, value in env.items():
        upper = key.upper()
        if (upper in {"PATH", "LANG", "TZ", "TERM", "USER", "LOGNAME"} or upper.startswith("LC_")):
            if isinstance(value, str) and not re.search(r"(?:TOKEN|KEY|SECRET|PASSWORD)$", upper):
                allowed[key] = value
    return allowed


def request(job_id: str, line: str, cwd: str, env: dict[str, str], timeout: float) -> str:
    folder = jobs_dir() / job_id
    baseline_path = folder / "inspect-policy.json"
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        policy = Policy.from_dict(baseline["policy"])
        backend = baseline["backend"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise PolicyError("inspect policy is missing or invalid") from exc
    scratch = Path(policy.workspaces[0]).resolve()
    requested_cwd = Path(cwd)
    try:
        relative = requested_cwd.relative_to(Path("/tmp/csa-work"))
    except ValueError:
        pass
    else:
        # Workers see the stable sandbox path; hooks run on the host and must
        # translate it back to the job-private scratch before validating it.
        requested_cwd = scratch / relative
    canonical = str(requested_cwd.resolve())
    allowed = [*policy.workspaces, *policy.readonly]
    if not any(_inside(canonical, root) for root in allowed):
        raise PolicyError("inspect shell cwd is outside scratch and read-only grants")
    allowed_env = safe_environment(env)
    if policy.network_marker:
        if env.get("CSA_INSPECT_NETNS") != policy.network_marker:
            raise PolicyError("Codex inspect shell is missing its csa isolated-network marker")
        allowed_env["CSA_INSPECT_NETNS"] = policy.network_marker
    command = Command(["/bin/sh", "-lc", line], canonical, allowed_env, Network.EGRESS, timeout)
    make_private_dir(folder)
    path = folder / ("inspect-command-" + secrets.token_hex(16) + ".json")
    write_json(path, {"version": 1, "policy": policy.to_dict(), "command": command.to_dict(), "backend": backend})
    launcher = Path(__file__).resolve().parents[1] / "__main__.py"
    return shlex.join([python_executable(), "-I", str(launcher), "--request", str(path), "--parent-pid"]) + " $$"


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath((path, root)) == root
    except ValueError:
        return False
