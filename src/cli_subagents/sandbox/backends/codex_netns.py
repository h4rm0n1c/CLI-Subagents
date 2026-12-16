"""Mount an inspect DNS resolver, optionally attach slirp, and exec Codex."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import select
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from cli_subagents.sandbox.backends.network import install_routes, require_route_tools


def _mount(source: bytes, target: bytes, flags: int, filesystem: bytes | None = None,
           data: bytes | None = None) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(source, target, filesystem, flags, data) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), os.fsdecode(target))


def _mount_resolver(source: str) -> None:
    target = b"/etc/resolv.conf"
    _mount(os.fsencode(source), target, 4096)  # MS_BIND
    _mount(None, target, 4096 | 32 | 1)  # MS_BIND | MS_REMOUNT | MS_RDONLY


def _umount_private(path: str) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.umount2(os.fsencode(path), 2) != 0:  # MNT_DETACH; bind mounts retain references
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), path)


def _mount_private_scratch(source: str, host_tmp: str, readonly_paths: list[str] | None = None,
                           writable_paths: list[str] | None = None) -> None:
    """Replace /tmp, selectively restore grants, then detach the holding mount."""
    holder = Path(host_tmp)
    _mount(b"/tmp", os.fsencode(holder), 4096)  # MS_BIND, within a private mount namespace
    # The containing mount namespace is private; make this bind private too.
    _mount(None, os.fsencode(holder), 16384 | 262144, None, None)  # MS_REC | MS_PRIVATE
    _mount(b"tmpfs", b"/tmp", 2 | 4, b"tmpfs", b"mode=1777,size=256m")  # NOSUID | NODEV
    target = Path("/tmp/csa-work")
    target.mkdir(mode=0o700)
    _mount(os.fsencode(source), os.fsencode(target), 4096)  # MS_BIND
    paths = [(path, True) for path in readonly_paths or []] + [(path, False) for path in writable_paths or []]
    paths.sort(key=lambda item: (item[0].count("/"), item[0], item[1]))
    mounted: set[str] = set()
    for value, read_only in paths:
        path = Path(value).resolve(strict=False)
        try:
            relative = path.relative_to("/tmp")
        except ValueError:
            continue
        if not relative.parts:
            raise RuntimeError("Codex inspect cannot grant the host /tmp root")
        if str(path) == "/tmp/csa-work" or str(path).startswith("/tmp/csa-work/"):
            raise RuntimeError("Codex inspect grant overlaps its reserved /tmp/csa-work alias")
        key = str(path)
        if key in mounted:
            continue
        source_path = holder / relative
        target_path = Path("/tmp") / relative
        if not source_path.exists():
            if read_only:
                raise RuntimeError(f"Codex inspect /tmp read grant disappeared: {path}")
            continue
        if source_path.is_dir():
            target_path.mkdir(parents=True, exist_ok=True)
        else:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.touch(exist_ok=True)
        _mount(os.fsencode(source_path), os.fsencode(target_path), 4096)
        if read_only:
            _mount(None, os.fsencode(target_path), 4096 | 32 | 1, None, None)  # MS_BIND | REMOUNT | RDONLY
        mounted.add(key)
    _umount_private(str(holder))
    holder.rmdir()


def main() -> int:
    args = sys.argv[1:]
    try:
        resolver = args[args.index("--resolver") + 1]
        host_ips = json.loads(args[args.index("--host-addresses") + 1])
        allow_networks = json.loads(args[args.index("--allow-networks") + 1])
        scratch = args[args.index("--scratch") + 1]
        host_tmp = args[args.index("--host-tmp") + 1]
        readonly_paths = json.loads(args[args.index("--readonly-paths") + 1])
        writable_paths = json.loads(args[args.index("--writable-paths") + 1])
        unshare = args[args.index("--unshare") + 1]
        uid = int(args[args.index("--uid") + 1])
        gid = int(args[args.index("--gid") + 1])
        command = args[args.index("--") + 1:]
        slirp = args[args.index("--slirp") + 1] if "--slirp" in args else None
        if not command:
            raise ValueError("Codex inspect network wrapper has no command")
        if not Path(unshare).is_absolute():
            raise ValueError("Codex inspect requires an absolute util-linux unshare path")
        try:
            help_text = subprocess.run([unshare, "--help"], check=True, capture_output=True,
                                       text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("cannot check util-linux unshare user-mapping support") from exc
        if "--map-user" not in help_text or "--map-group" not in help_text:
            raise RuntimeError("Codex inspect requires util-linux unshare with --map-user and --map-group")
        if "--mount-namespace" in args:
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.unshare(0x00020000) != 0:  # CLONE_NEWNS
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error), "unshare mount namespace")
            if libc.mount(None, b"/", None, 16384 | 262144, None) != 0:  # MS_REC | MS_PRIVATE
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error), "make mount propagation private")
        _mount_resolver(resolver)
        _mount_private_scratch(scratch, host_tmp, readonly_paths, writable_paths)
        networker = None
        if slirp:
            ready_read, ready_write = os.pipe()
            networker = subprocess.Popen(
                [slirp, "--configure", "--disable-host-loopback", "--enable-sandbox", "--ready-fd",
                 str(ready_write), str(os.getpid()), "tap0"],
                pass_fds=(ready_write,), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            os.close(ready_write)
            ready, _, _ = select.select([ready_read], [], [], 10)
            configured = bool(ready and os.read(ready_read, 1))
            os.close(ready_read)
            if not configured:
                networker.terminate()
                raise RuntimeError("slirp4netns could not configure Codex inspect networking")
        ip, _ = require_route_tools()
        dns = [line.split()[1] for line in Path(resolver).read_text(encoding="utf-8").splitlines()
               if line.startswith("nameserver ")]
        install_routes(ip, dns=dns, host_ips=host_ips, allow_networks=allow_networks)
        # Keep network-admin capabilities until routes and resolver are set.
        # A nested user namespace maps Codex back to the real host IDs, giving
        # it no capabilities while leaving the prepared network policy intact.
        mapped = [unshare, "--user", f"--map-user={uid}", f"--map-group={gid}", "--", *command]
        os.execvpe(mapped[0], mapped, os.environ)
    except Exception as exc:
        print(f"csa: Codex inspect network setup failed: {exc}", file=sys.stderr)
        return 125
    return 125


if __name__ == "__main__":
    raise SystemExit(main())
