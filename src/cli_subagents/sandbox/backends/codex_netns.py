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


def _mount_resolver(source: str) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    target = b"/etc/resolv.conf"
    source_b = os.fsencode(source)
    if libc.mount(source_b, target, None, 4096, None) != 0:  # MS_BIND
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), "/etc/resolv.conf")
    if libc.mount(None, target, None, 4096 | 32 | 1, None) != 0:  # bind remount readonly
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), "/etc/resolv.conf")


def main() -> int:
    args = sys.argv[1:]
    try:
        resolver = args[args.index("--resolver") + 1]
        host_ips = json.loads(args[args.index("--host-addresses") + 1])
        allow_networks = json.loads(args[args.index("--allow-networks") + 1])
        command = args[args.index("--") + 1:]
        slirp = args[args.index("--slirp") + 1] if "--slirp" in args else None
        if not command:
            raise ValueError("Codex inspect network wrapper has no command")
        if "--mount-namespace" in args:
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.unshare(0x00020000) != 0:  # CLONE_NEWNS
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error), "unshare mount namespace")
            if libc.mount(None, b"/", None, 16384 | 262144, None) != 0:  # MS_REC | MS_PRIVATE
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error), "make mount propagation private")
        _mount_resolver(resolver)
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
        _drop_capabilities()
        os.execvpe(command[0], command, os.environ)
    except Exception as exc:
        print(f"csa: Codex inspect network setup failed: {exc}", file=sys.stderr)
        return 125
    return 125


def _drop_capabilities() -> None:
    """Drop effective, permitted, inheritable, bounding and ambient capabilities."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    # Linux capability ABI v3, two 32-bit words cover all current capabilities.
    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]

    header = Header(0x20080522, 0)
    data = (Data * 2)()
    # PR_CAPBSET_DROP=24; PR_CAP_AMBIENT=47, PR_CAP_AMBIENT_CLEAR_ALL=4.
    for capability in range(64):
        result = libc.prctl(24, capability, 0, 0, 0)
        if result != 0 and ctypes.get_errno() != 22:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), "drop bounding capability")
    if libc.prctl(47, 4, 0, 0, 0) != 0 and ctypes.get_errno() != 22:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), "drop ambient capabilities")
    if libc.capset(ctypes.byref(header), ctypes.byref(data)) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), "drop process capabilities")


if __name__ == "__main__":
    raise SystemExit(main())
