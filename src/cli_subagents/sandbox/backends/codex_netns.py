"""Mount an inspect DNS resolver, optionally attach slirp, and exec Codex."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import select
import subprocess
import sys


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
        os.execvpe(command[0], command, os.environ)
    except Exception as exc:
        print(f"csa: Codex inspect network setup failed: {exc}", file=sys.stderr)
        return 125
    return 125


if __name__ == "__main__":
    raise SystemExit(main())
