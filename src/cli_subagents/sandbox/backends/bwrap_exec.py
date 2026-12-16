"""Private helper that builds and runs one bwrap command."""

from __future__ import annotations

import json
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from cli_subagents.sandbox.backends.network import (SLIRP_DNS_ADDRESS, host_addresses, install_routes,
                                                    pasta_dns_address, pasta_dns_host, require_route_tools)


def _env(source: dict[str, str], home: str, token_file: str) -> dict[str, str]:
    allowed = {}
    for key, value in source.items():
        upper = key.upper()
        if (upper in {"PATH", "LANG", "TZ", "TERM", "USER", "LOGNAME"} or upper.startswith("LC_")):
            if not re.search(r"(?:TOKEN|KEY|SECRET|PASSWORD)$", upper):
                allowed[key] = value
    allowed["HOME"] = home
    allowed["CSA_SCRATCH"] = "/tmp/csa-work"
    allowed["GIT_CONFIG_GLOBAL"] = "/tmp/csa-work/.csa/gitconfig"
    allowed["GIT_CONFIG_NOSYSTEM"] = "1"
    allowed["GH_CONFIG_DIR"] = "/tmp/csa-work/.csa/gh"
    if token_file:
        allowed["GH_TOKEN"] = Path(token_file).read_text(encoding="utf-8").strip()
    return allowed


def _parents(argv: list[str], path: str) -> None:
    parts = Path(path).parts
    current = parts[0]
    for part in parts[1:-1]:
        current = str(Path(current) / part)
        argv += ["--dir", current]


def _sandbox_cwd(cwd: str, scratch: Path) -> str:
    """Translate cwd only when it is in the scratch workspace; read grants stay host paths."""
    target = Path(cwd).resolve()
    root = scratch.resolve()
    try:
        relative = target.relative_to(root)
    except ValueError:
        return str(target)
    return str(Path("/tmp/csa-work") / relative)


def _codex_scratch_source(scratch: Path, alias: str = "/tmp/csa-work") -> str:
    """Use Codex's writable mount only when it is the exact policy scratch inode."""
    try:
        expected = os.stat(scratch)
        mounted = os.stat(alias)
    except OSError as exc:
        raise RuntimeError(f"Codex inspect scratch alias is unavailable: {exc}") from exc
    if not stat.S_ISDIR(expected.st_mode) or not stat.S_ISDIR(mounted.st_mode):
        raise RuntimeError("Codex inspect scratch and namespace alias must be directories")
    if (expected.st_dev, expected.st_ino) != (mounted.st_dev, mounted.st_ino):
        raise RuntimeError("Codex inspect /tmp/csa-work does not match the policy scratch")
    return alias


def _nameservers() -> list[str]:
    candidates = [Path("/etc/resolv.conf")]
    addresses = []
    for source in candidates:
        try:
            for line in source.read_text(encoding="utf-8").splitlines():
                fields = line.split()
                if len(fields) >= 2 and fields[0] == "nameserver":
                    try:
                        address = ipaddress.ip_address(fields[1])
                    except ValueError:
                        continue
                    if not address.is_loopback:
                        addresses.append(str(address))
        except OSError:
            continue
    # systemd-resolved's stub listens only on host loopback, which is deliberately
    # unreachable from inspect. Use its real upstream list when the stub is active.
    if not addresses:
        try:
            for line in Path("/run/systemd/resolve/resolv.conf").read_text(encoding="utf-8").splitlines():
                fields = line.split()
                if len(fields) >= 2 and fields[0] == "nameserver":
                    try:
                        address = ipaddress.ip_address(fields[1])
                    except ValueError:
                        continue
                    if not address.is_loopback:
                        addresses.append(str(address))
        except OSError:
            pass
    return list(dict.fromkeys(addresses))


def _shared_resolver() -> str:
    """Copy the already-isolated parent namespace resolver or fail closed."""
    try:
        contents = Path("/etc/resolv.conf").read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"cannot read the parent inspect resolver: {exc}") from exc
    found = False
    for line in contents.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            try:
                ipaddress.ip_address(fields[1])
            except ValueError:
                continue
            found = True
    if not found:
        raise RuntimeError("parent inspect resolver has no valid nameserver")
    return contents


def prepare_scratch(scratch: Path, resolver_source: Path) -> None:
    """Create immutable launcher support files before a Codex sandbox starts."""
    internals = scratch / ".csa"
    internals.mkdir(mode=0o700, exist_ok=True)
    (internals / "home").mkdir(mode=0o700, exist_ok=True)
    (internals / "gh").mkdir(mode=0o700, exist_ok=True)
    gitconfig = internals / "gitconfig"
    gitconfig.write_text("[safe]\n\tdirectory = *\n", encoding="utf-8")
    gitconfig.chmod(0o600)
    resolver_text = resolver_source.read_text(encoding="utf-8")
    if not any(line.split()[:1] == ["nameserver"] and len(line.split()) > 1
               and _valid_ip(line.split()[1]) for line in resolver_text.splitlines()):
        raise RuntimeError("inspect resolver has no valid nameserver")
    resolver = internals / "resolv.conf"
    resolver.write_text(resolver_text, encoding="utf-8")
    resolver.chmod(0o600)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def main() -> int:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    scratch = Path(data["workspaces"][0])
    sandbox_work = "/tmp/csa-work"
    internals = scratch / ".csa"
    home = sandbox_work + "/.csa/home"
    gitconfig = internals / "gitconfig"
    share_network = bool(data.get("share_network"))
    parent_resolver = ""
    if data["network"] == "egress" and share_network:
        try:
            parent_resolver = _shared_resolver()
            if not internals.is_dir() or not (internals / "home").is_dir() or not (internals / "gh").is_dir():
                raise RuntimeError("Codex inspect scratch support directories were not prepared")
            if not gitconfig.is_file() or not (internals / "resolv.conf").is_file():
                raise RuntimeError("Codex inspect scratch support files were not prepared")
            if (internals / "resolv.conf").read_text(encoding="utf-8") != parent_resolver:
                raise RuntimeError("Codex inspect resolver changed after launch setup")
        except Exception as exc:
            print(f"inspect egress parent DNS unavailable: {exc}", file=sys.stderr)
            return 125
        nameservers = []
    else:
        nameservers = _nameservers()
        if data["network"] == "egress" and not nameservers:
            print("inspect egress could not find a host DNS resolver", file=sys.stderr)
            return 125
    ip = nsenter = None
    host_ips: list[str] = []
    pasta_dns = ""
    if data["network"] == "egress" and not data.get("share_network"):
        try:
            ip, nsenter = require_route_tools()
            host_ips = host_addresses(ip)
            if data.get("pasta"):
                pasta_dns = pasta_dns_address(ip)
        except Exception as exc:
            print(f"inspect egress route isolation unavailable: {exc}", file=sys.stderr)
            return 125
    resolv = internals / "resolv.conf"
    dns_address = pasta_dns if data["network"] == "egress" and data.get("pasta") and not share_network else SLIRP_DNS_ADDRESS
    dns_host = ""
    if data["network"] == "egress" and data.get("pasta") and not share_network:
        try:
            dns_host = pasta_dns_host(nameservers)
        except Exception as exc:
            print(f"inspect egress DNS forwarding unavailable: {exc}", file=sys.stderr)
            return 125
    if not share_network:
        os.makedirs(internals, mode=0o700, exist_ok=True)
        os.makedirs(internals / "home", mode=0o700, exist_ok=True)
        gitconfig.write_text("[safe]\n\tdirectory = *\n", encoding="utf-8")
        os.chmod(gitconfig, 0o600)
        os.makedirs(internals / "gh", mode=0o700, exist_ok=True)
        resolv.write_text(f"nameserver {dns_address}\n", encoding="utf-8")
        os.chmod(resolv, 0o600)
    scratch_source = str(scratch)
    staging = "/.csa-inspect-scratch-source"
    if share_network:
        try:
            scratch_source = _codex_scratch_source(scratch, sandbox_work)
        except Exception as exc:
            print(f"inspect Codex scratch verification failed: {exc}", file=sys.stderr)
            return 125
    argv = [data["bwrap"], "--unshare-all", "--new-session", "--die-with-parent", "--cap-drop", "ALL",
            "--ro-bind", "/", "/", "--ro-bind", str(resolv), "/etc/resolv.conf",
            "--proc", "/proc", "--dev", "/dev"]
    if share_network:
        argv += ["--dir", staging, "--dir", staging + "/scratch", "--bind", scratch_source, staging + "/scratch"]
    argv += ["--tmpfs", "/tmp", "--tmpfs", "/run", "--dir", sandbox_work,
             "--bind", staging + "/scratch" if share_network else scratch_source, sandbox_work]
    if share_network:
        # The target mount retains the scratch inode; the staging path itself is
        # replaced so the command cannot browse it as a second workspace path.
        argv += ["--tmpfs", staging]
    argv += ["--tmpfs", str(Path.home()), "--tmpfs", home]
    if data.get("share_network"):
        argv += ["--share-net"]
    mask_dir = Path(sandbox_work) / ".csa" if share_network else internals
    mask_fd, mask_name = tempfile.mkstemp(prefix="empty-mask-", dir=mask_dir)
    os.fchmod(mask_fd, 0o400)
    os.close(mask_fd)
    empty_mask = Path(mask_name)
    for path in data["readonly"]:
        _parents(argv, path)
        argv += ["--ro-bind", path, path]
    for path in data["denied"]:
        if not os.path.lexists(path):
            continue
        _parents(argv, path)
        argv += (["--tmpfs", path] if os.path.isdir(path) else ["--ro-bind", str(empty_mask), path])
    cwd = _sandbox_cwd(data["cwd"], scratch)
    argv += ["--chdir", cwd, "--clearenv"]
    env = _env(data["env"], home, data["token_file"])
    for key, value in env.items():
        argv += ["--setenv", key, value]
    # A private pipe delays the command until pasta has attached to the fresh net
    # namespace. The command itself never sees the host's inherited environment.
    read_fd, write_fd = os.pipe()
    info_read, info_write = os.pipe()
    argv += ["--info-fd", str(info_write), "--block-fd", str(read_fd), "--", *data["argv"]]
    try:
        child = subprocess.Popen(argv, pass_fds=(read_fd, info_write))
        os.close(read_fd)
        os.close(info_write)
        info_write = -1
        with os.fdopen(info_read, "r", encoding="utf-8") as info_pipe:
            info = json.load(info_pipe)
        namespace_pid = info.get("child-pid") if isinstance(info, dict) else None
        if not isinstance(namespace_pid, int) or namespace_pid <= 0:
            print("bwrap did not report its sandbox child PID", file=sys.stderr)
            child.terminate()
            return 125
        if data["network"] == "egress" and not data.get("share_network"):
            pasta = data.get("pasta")
            if pasta:
                pasta_argv = [pasta, "--quiet", "--config-net", "--no-map-gw", "-t", "none", "-u", "none",
                              "-T", "none", "-U", "none", "--dns-forward", dns_address,
                              "--dns-host", dns_host]
                attached = subprocess.run([*pasta_argv, str(namespace_pid)], stdin=subprocess.DEVNULL,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                          timeout=10, check=False)
                if attached.returncode:
                    detail = attached.stderr.decode(errors="replace").strip()[:500]
                    print("pasta could not configure the isolated network namespace" +
                          (f": {detail}" if detail else ""), file=sys.stderr)
                    child.terminate()
                    return 125
            else:
                slirp = data.get("slirp4netns")
                if not slirp:
                    print("inspect egress requires pasta or slirp4netns", file=sys.stderr)
                    child.terminate()
                    return 125
                ready_read, ready_write = os.pipe()
                networker = subprocess.Popen([slirp, "--configure", "--disable-host-loopback", "--enable-sandbox",
                                               "--ready-fd", str(ready_write), str(namespace_pid), "tap0"],
                                               pass_fds=(ready_write,), stdin=subprocess.DEVNULL,
                                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                os.close(ready_write)
                os.set_blocking(ready_read, False)
                import select
                ready, _, _ = select.select([ready_read], [], [], 10)
                if not ready or not os.read(ready_read, 1):
                    print("slirp4netns could not configure the isolated network namespace", file=sys.stderr)
                    child.terminate()
                    networker.terminate()
                    return 125
                os.close(ready_read)
            try:
                install_routes(ip, dns=[dns_address], host_ips=host_ips,
                               allow_networks=data.get("allow_networks", []), nsenter=nsenter,
                               target_pid=namespace_pid)
            except Exception as exc:
                print(f"inspect egress route isolation failed: {exc}", file=sys.stderr)
                child.terminate()
                return 125
        os.write(write_fd, b"1")
        os.close(write_fd)
        return child.wait()
    finally:
        empty_mask.unlink(missing_ok=True)
        for fd in (read_fd, write_fd, info_read, info_write):
            try:
                os.close(fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
