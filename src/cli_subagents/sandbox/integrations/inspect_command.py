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


def _baseline(job_id: str) -> tuple[Path, dict[str, Any], Policy]:
    job = jobs_dir() / job_id
    path = job / "inspect-policy.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return job, data, Policy.from_dict(data["policy"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise PolicyError("inspect policy is missing or invalid") from exc


def validated_cwd(policy: Policy, cwd: str) -> str:
    """Map the stable in-sandbox scratch path to its host job path and validate it."""
    scratch = Path(policy.workspaces[0]).resolve()
    requested_cwd = Path(cwd)
    try:
        relative = requested_cwd.relative_to(Path("/tmp/csa-work"))
    except ValueError:
        pass
    else:
        requested_cwd = scratch / relative
    canonical = str(requested_cwd.resolve())
    allowed = [*policy.workspaces, *policy.readonly]
    if not any(_inside(canonical, root) for root in allowed):
        raise PolicyError("inspect shell cwd is outside scratch and read-only grants")
    return canonical


def host_cwd(job_id: str, cwd: str) -> str:
    """Return the validated host path for a worker's cwd."""
    _job, _data, policy = _baseline(job_id)
    return validated_cwd(policy, cwd)


def request(job_id: str, line: str, cwd: str, env: dict[str, str], timeout: float) -> str:
    folder, baseline, policy = _baseline(job_id)
    backend = baseline["backend"]
    canonical = validated_cwd(policy, cwd)
    allowed_env = safe_environment(env)
    if policy.network_marker:
        if env.get("CSA_INSPECT_NETNS") != policy.network_marker:
            raise PolicyError("Codex inspect shell is missing its csa isolated-network marker")
        allowed_env["CSA_INSPECT_NETNS"] = policy.network_marker
    command = Command(["/bin/sh", "-lc", line], canonical, allowed_env, Network.EGRESS, timeout)
    requests = folder / "inspect-requests"
    make_private_dir(requests)
    path = requests / ("inspect-command-" + secrets.token_hex(16) + ".json")
    write_json(path, {"version": 1, "policy": policy.to_dict(), "command": command.to_dict()})
    launcher = Path(__file__).resolve().parents[1] / "__main__.py"
    return shlex.join([python_executable(), "-I", str(launcher), "--request", str(path), "--parent-pid"]) + " $$"


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath((path, root)) == root
    except ValueError:
        return False
