"""Private helper that builds and runs one bwrap command."""

from __future__ import annotations

import json
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def _env(source: dict[str, str], home: str, token_file: str) -> dict[str, str]:
    allowed = {}
    for key, value in source.items():
        upper = key.upper()
        if (upper in {"PATH", "LANG", "TZ", "TERM", "USER", "LOGNAME"} or upper.startswith("LC_")):
            if not re.search(r"(?:TOKEN|KEY|SECRET|PASSWORD)$", upper):
                allowed[key] = value
    allowed["HOME"] = home
    allowed["GIT_CONFIG_GLOBAL"] = "/tmp/csa-work/gitconfig"
    allowed["GIT_CONFIG_NOSYSTEM"] = "1"
    allowed["GH_CONFIG_DIR"] = "/tmp/csa-work/gh"
    if token_file:
        allowed["GH_TOKEN"] = Path(token_file).read_text(encoding="utf-8").strip()
    return allowed


def _parents(argv: list[str], path: str) -> None:
    parts = Path(path).parts
    current = parts[0]
    for part in parts[1:-1]:
        current = str(Path(current) / part)
        argv += ["--dir", current]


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


def main() -> int:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    scratch = Path(data["workspaces"][0])
    sandbox_work = "/tmp/csa-work"
    home = sandbox_work + "/home"
    os.makedirs(scratch / "home", mode=0o700, exist_ok=True)
    gitconfig = scratch / "gitconfig"
    gitconfig.write_text("[safe]\n\tdirectory = *\n", encoding="utf-8")
    os.chmod(gitconfig, 0o600)
    os.makedirs(scratch / "gh", mode=0o700, exist_ok=True)
    nameservers = _nameservers()
    if data["network"] == "egress" and not nameservers:
        print("inspect egress could not find a host DNS resolver", file=sys.stderr)
        return 125
    resolv = scratch / "resolv.conf"
    dns_addresses = (["10.0.2.3"] if not data.get("pasta") else nameservers)
    resolv.write_text("".join(f"nameserver {item}\n" for item in dns_addresses), encoding="utf-8")
    os.chmod(resolv, 0o600)
    argv = [data["bwrap"], "--unshare-all", "--new-session", "--die-with-parent", "--cap-drop", "ALL",
            "--ro-bind", "/", "/", "--ro-bind", str(resolv), "/etc/resolv.conf",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
            "--dir", sandbox_work, "--bind", str(scratch), sandbox_work,
            "--tmpfs", str(Path.home()), "--tmpfs", home]
    mask_fd, mask_name = tempfile.mkstemp(prefix=".csa-empty-mask-", dir=scratch)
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
    cwd = data["cwd"]
    if cwd == str(scratch) or str(scratch) in Path(cwd).parents:
        cwd = sandbox_work + str(Path(cwd).relative_to(scratch))
    argv += ["--chdir", cwd, "--clearenv"]
    env = _env(data["env"], home, data["token_file"])
    for key, value in env.items():
        argv += ["--setenv", key, value]
    # A private pipe delays the command until pasta has attached to the fresh net
    # namespace. The command itself never sees the host's inherited environment.
    read_fd, write_fd = os.pipe()
    if read_fd != 3:
        os.dup2(read_fd, 3)
        os.close(read_fd)
        read_fd = 3
    argv += ["--block-fd", "3", "--", *data["argv"]]
    try:
        child = subprocess.Popen(argv, pass_fds=(read_fd,))
        os.close(read_fd)
        if data["network"] == "egress":
            pasta = data.get("pasta")
            if pasta:
                pasta_argv = [pasta, "--quiet", "--no-map-gw"]
                for address in nameservers:
                    pasta_argv += ["--dns-forward", address]
                attached = subprocess.run([*pasta_argv, str(child.pid)], stdin=subprocess.DEVNULL,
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
                                               "--ready-fd", str(ready_write), str(child.pid), "tap0"],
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
        os.write(write_fd, b"1")
        os.close(write_fd)
        return child.wait()
    finally:
        empty_mask.unlink(missing_ok=True)
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
