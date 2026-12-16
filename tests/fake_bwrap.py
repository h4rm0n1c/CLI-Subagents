"""Test stand-in for bwrap; records argv and models --clearenv/--setenv."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys


def main() -> int:
    argv = sys.argv[1:]
    if "--info-fd" in argv:
        fd = int(argv[argv.index("--info-fd") + 1])
        supplied_pid = os.environ.get("FAKE_BWRAP_CHILD_PID", "4242")
        child_pid = os.getpid() if supplied_pid == "self" else int(supplied_pid)
        os.write(fd, json.dumps({"child-pid": child_pid}).encode())
        os.close(fd)
    if "--block-fd" in argv:
        fd = int(argv[argv.index("--block-fd") + 1])
        event = os.environ.get("FAKE_BWRAP_BLOCK_EVENT")

        def mark(value):
            if event:
                with open(event, "a", encoding="utf-8") as stream:
                    stream.write(value + "\n")

        if event:
            signal.signal(signal.SIGTERM, lambda *_: (mark("terminated"), sys.exit(0)))
        released = os.read(fd, 1)
        mark("released" if released else "eof")
        os.close(fd)
    record = os.environ.get("FAKE_BWRAP_RECORD")
    if record:
        Path(record).write_text(json.dumps(argv), encoding="utf-8")
    if "--" not in argv:
        return 64
    split = argv.index("--")
    setup, command = argv[:split], argv[split + 1:]
    env = {}
    index = 0
    while index < len(setup):
        if setup[index] == "--setenv" and index + 2 < len(setup):
            env[setup[index + 1]] = setup[index + 2]
            index += 3
        else:
            index += 1
    return subprocess.run(command, env=env, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
