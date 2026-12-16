"""Opt-in integration checks for the real Linux inspect backend.

Run explicitly with CSA_LIVE_BWRAP=1. These tests never inspect credential
contents; they only ask the sandbox to open known sensitive paths.
"""

from __future__ import annotations

import os
from pathlib import Path
import socket
import secrets
import subprocess
import sys
import tempfile
import unittest

from cli_subagents.sandbox.backends.bwrap import BwrapBackend
from cli_subagents.sandbox.launcher import execute
from cli_subagents.sandbox.model import Command, Network, Policy


@unittest.skipUnless(os.environ.get("CSA_LIVE_BWRAP") == "1", "set CSA_LIVE_BWRAP=1 to run real bwrap checks")
class LiveBwrapTests(unittest.TestCase):
    def setUp(self):
        ready, reason = BwrapBackend().availability()
        if not ready:
            self.skipTest(reason)
        self.temp = tempfile.TemporaryDirectory(prefix="csa-live-bwrap-")
        self.root = Path(self.temp.name)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.repo = Path(__file__).resolve().parents[1]
        self.policy = Policy([str(self.scratch)], readonly=[str(self.repo)], denied=[], inspect=True)
        self.backend = {"name": "bwrap", "command": ["bwrap"]}

    def tearDown(self):
        if hasattr(self, "temp"):
            self.temp.cleanup()

    def run_shell(self, line, network=Network.NONE, *, env=None):
        command = Command(["/bin/sh", "-lc", line], str(self.repo), env or dict(os.environ), network, 20)
        return execute(self.policy, command, self.backend, self.scratch)

    def test_readonly_repo_and_private_scratch(self):
        self.assertEqual(self.run_shell("git log -1 >/dev/null && git rev-list --count HEAD >/dev/null && "
                                        "python3 -I -c 'print(1)' >/dev/null && "
                                        "rg -n 'Policy' src/cli_subagents/sandbox/model.py >/dev/null && "
                                        "jq --version >/dev/null && printf hi > /tmp/csa-work/ok"), 0)
        self.assertTrue((self.scratch / "ok").exists())

    def test_host_sockets_and_outside_writes_are_unavailable(self):
        session = Path(f"/run/user/{os.getuid()}")
        docker = [Path("/run/docker.sock"), Path("/var/run/docker.sock"), Path("/run/dbus/system_bus_socket"), session / "bus"]
        for path in docker:
            self.assertEqual(self.run_shell(f"test ! -S {str(path)!r}"), 0)
        outside = self.root / "must-not-exist"
        self.assertEqual(self.run_shell(f"! touch {str(outside)!r}"), 0)
        self.assertFalse(outside.exists())

    def test_host_abstract_unix_sockets_are_unavailable(self):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        name = "csa-inspect-" + secrets.token_hex(8)
        listener.bind("\0" + name)
        listener.listen(1)
        try:
            script = ("import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(1); "
                      "sys.exit(0 if s.connect_ex('\\0" + name + "') else 1)")
            self.assertEqual(self.run_shell(f"python3 -I -c {script!r}"), 0)
        finally:
            listener.close()

    def test_restricted_github_token_is_the_only_optional_credential(self):
        token = self.root / "dummy-token"
        token.write_text("dummy-restricted-token\n", encoding="utf-8")
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], denied=[str(token)],
                        inspect=True, token_file=str(token))
        command = Command(["/bin/sh", "-lc", "test \"$GH_TOKEN\" = dummy-restricted-token"], str(self.repo),
                          {**os.environ, "GITHUB_TOKEN": "hostile-value"}, Network.NONE, 10)
        self.assertEqual(execute(policy, command, self.backend, self.scratch), 0)

    def test_sensitive_files_host_processes_and_hostile_environment_are_hidden(self):
        targets = [Path.home() / ".ssh", Path.home() / ".config/gh/hosts.yml",
                   Path.home() / ".claude/.credentials.json", Path.home() / ".codex/auth.json"]
        checks = "; ".join(f"test ! -e {str(path)!r} || exit 20" for path in targets)
        hostile = {**os.environ, "SSH_AUTH_SOCK": "/tmp/fake-agent", "GH_TOKEN": "host-token",
                   "GITHUB_TOKEN": "host-token", "ANTHROPIC_API_KEY": "host-key", "DISPLAY": ":0"}
        host_pid = os.getpid()
        line = (f"{checks}; test ! -e /proc/{host_pid} || exit 21; "
                "! env | grep -E 'SSH_AUTH_SOCK|GH_TOKEN|GITHUB_TOKEN|ANTHROPIC_API_KEY|DISPLAY' >/dev/null")
        self.assertEqual(self.run_shell(line, env=hostile), 0)

    def test_egress_dns_https_and_host_loopback_denial(self):
        if not (Path("/usr/bin/curl").exists() or Path("/bin/curl").exists()):
            self.skipTest("curl is unavailable")
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            self.assertEqual(self.run_shell(f"! curl --connect-timeout 2 -sS http://127.0.0.1:{port}/ >/dev/null 2>&1 && curl --connect-timeout 8 -fsS https://api.github.com/ >/dev/null", Network.EGRESS), 0)
        finally:
            listener.close()


if __name__ == "__main__":
    unittest.main()
