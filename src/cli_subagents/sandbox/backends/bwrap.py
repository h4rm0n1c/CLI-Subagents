"""Linux bubblewrap backend for inspect jobs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

from cli_subagents.sandbox.model import BackendInfo, BackendRequest, Command, Network, Policy, PolicyError
from cli_subagents.sandbox.backends.network import require_route_tools


def _program(name: str) -> str | None:
    return shutil.which(name)


class BwrapBackend:
    name = "bwrap"

    def availability(self) -> tuple[bool, str]:
        if not sys.platform.startswith("linux"):
            return False, "bubblewrap inspect is available on Linux only"
        bwrap, pasta = _program("bwrap"), _program("pasta") or _program("slirp4netns")
        if not bwrap:
            return False, "bwrap is missing"
        if not pasta:
            return False, "pasta or slirp4netns is missing for isolated egress networking"
        try:
            require_route_tools()
        except Exception as exc:
            return False, str(exc)
        try:
            result = subprocess.run([bwrap, "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true"],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"bwrap user namespace check failed: {exc}"
        if result.returncode:
            return False, "bwrap user namespace check failed: " + result.stderr.decode(errors="replace")[:300]
        return True, "Linux bubblewrap"

    def ready(self, settings: Any) -> BackendInfo:
        ok, why = self.availability()
        if not ok:
            raise PolicyError(why)
        bwrap = str(_program("bwrap"))
        result = subprocess.run([bwrap, "--version"], capture_output=True, text=True, timeout=5, check=False)
        version = result.stdout.strip() if result.returncode == 0 else "unknown"
        return BackendInfo(self.name, [bwrap], version, {"user_namespace": True,
            "pasta": _program("pasta"), "slirp4netns": _program("slirp4netns")})

    def prepare(self, policy: Policy, command: Command, executable: list[str], policy_path: Path) -> BackendRequest:
        if command.network == Network.PROXY:
            raise PolicyError("bwrap proxy networking is not implemented")
        if not policy.inspect:
            raise PolicyError("bwrap backend is reserved for inspect jobs")
        marker = command.env.get("CSA_INSPECT_NETNS", "")
        if policy.network_marker and marker != policy.network_marker:
            raise PolicyError("Codex inspect sandbox is missing its csa isolated-network marker")
        share_network = bool(policy.network_marker)
        if share_network and command.network != Network.EGRESS:
            raise PolicyError("Codex's isolated network marker is only valid for egress commands")
        if len(policy.workspaces) != 1:
            raise PolicyError("inspect requires one private scratch workspace")
        scratch = Path(policy.workspaces[0]).resolve()
        if not scratch.is_dir():
            raise PolicyError("inspect scratch workspace is missing")
        grants = [str(Path(item).resolve()) for item in policy.readonly]
        from cli_subagents.sandbox.policy import git_dirs_of_worktree
        metadata = []
        for grant in grants:
            marker = Path(grant) / ".git"
            if marker.is_file():
                metadata.extend(git_dirs_of_worktree(marker, workspace=grant))
        grants = list(dict.fromkeys([*grants, *metadata]))
        denied = list(policy.denied)
        if metadata:
            from cli_subagents.agy_review.paths import secret_reason
            for root in metadata:
                for folder, dirs, files in os.walk(root, followlinks=False):
                    for name in list(dirs):
                        path = str(Path(folder) / name)
                        if Path(path).is_symlink() or secret_reason(path, [str(Path.home())], trusted=root):
                            denied.append(path)
                            dirs.remove(name)
                    for name in files:
                        path = str(Path(folder) / name)
                        if secret_reason(path, [str(Path.home())], trusted=root):
                            denied.append(path)
        credentials = _secret_paths(policy, grants)
        for item in grants:
            if any(_overlap(item, secret) for secret in credentials):
                raise PolicyError(f"inspect read grant overlaps a credential path: {item}")
        denied = list(dict.fromkeys([*credentials, *denied]))
        cwd = str(Path(command.cwd).resolve())
        if not (_inside(cwd, str(scratch)) or any(_inside(cwd, item) for item in grants)):
            raise PolicyError("inspect command cwd is outside scratch and read grants")
        host_env = {}
        for key, value in command.env.items():
            upper = key.upper()
            if (upper in {"PATH", "LANG", "TZ", "TERM", "USER", "LOGNAME"} or upper.startswith("LC_")):
                if not re.search(r"(?:TOKEN|KEY|SECRET|PASSWORD)$", upper):
                    host_env[key] = value
        payload = {
            "bwrap": executable[0], "pasta": _program("pasta"), "slirp4netns": _program("slirp4netns"),
            "workspaces": [str(scratch)], "readonly": grants, "denied": denied,
            "runtime_dir": str(scratch.parent / "inspect-runtime"),
            "cwd": cwd, "argv": command.argv, "env": host_env,
            "network": command.network.value, "token_file": policy.token_file,
            "share_network": share_network,
            "allow_networks": policy.allow_networks,
        }
        return BackendRequest([sys.executable, "-I", str(Path(__file__).with_name("bwrap_exec.py")), str(policy_path)],
                             json.dumps(payload))


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath((path, root)) == root
    except ValueError:
        return False


def _overlap(path: str, root: str) -> bool:
    return _inside(path, root) or _inside(root, path)


def _secret_paths(policy: Policy, grants: list[str]) -> list[str]:
    from cli_subagents.agy_review.paths import HOME_SECRETS, SECRET_DIRS

    home = Path.home()
    values = [*(str(home / name) for name in HOME_SECRETS),
              *(str(home / name) for name in SECRET_DIRS),
              *(str(home / name) for name in (".config/gh", ".config/gcloud", ".config/opencode",
                  ".local/share/opencode", ".claude", ".codex", ".gemini", ".cargo/credentials",
                  ".cargo/credentials.toml", ".ssh", ".gnupg", ".docker", ".aws", ".azure", ".kube",
                  ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".local/share/keyrings"))]
    try:
        values += [str(path) for path in home.glob(".claude*")]
        values += [str(path) for path in (home / ".cargo").glob("credentials*")]
    except OSError:
        pass
    values += [str(home / name) for name in (".config/chromium", ".config/BraveSoftware/Brave-Browser",
        ".config/microsoft-edge", ".config/opera", ".config/vivaldi", ".local/share/konqueror")]
    values += [policy.token_file] if policy.token_file else []
    return list(dict.fromkeys(str(Path(item).expanduser().absolute()) for item in values if item))
