"""Opt-in integration checks for the real Linux inspect backend.

Run explicitly with CSA_LIVE_BWRAP=1. These tests never inspect credential
contents; they only ask the sandbox to open known sensitive paths.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import secrets
import shlex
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
        try:
            info = BwrapBackend().ready(None)
        except Exception as exc:
            reason = str(exc)
            self.skipTest(reason)
        self.temp = tempfile.TemporaryDirectory(prefix="csa-live-bwrap-")
        self.root = Path(self.temp.name)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.repo = Path(__file__).resolve().parents[1]
        self.policy = Policy([str(self.scratch)], readonly=[str(self.repo)], denied=[], inspect=True)
        self.backend = {"name": info.name, "command": info.command}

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
        directories = [Path.home() / ".ssh", Path.home() / ".config/gh"]
        files = [Path.home() / ".config/gh/hosts.yml", Path.home() / ".claude/.credentials.json",
                 Path.home() / ".codex/auth.json"]
        checks = []
        for path in directories:
            quoted = shlex.quote(str(path))
            checks.append(f"if test -d {quoted}; then test -z \"$(find {quoted} -mindepth 1 -print -quit)\" || exit 20; fi")
        for path in files:
            quoted = shlex.quote(str(path))
            checks.append(f"if test -e {quoted}; then test ! -s {quoted} || exit 21; fi")
        checks.append(f"if test -d {shlex.quote(str(Path.home() / '.config/gh'))}; then "
                       f"test -z \"$(find {shlex.quote(str(Path.home() / '.config/gh'))} -type f -print -quit)\" || exit 22; fi")
        hostile = {**os.environ, "SSH_AUTH_SOCK": "/tmp/fake-agent", "GH_TOKEN": "host-token",
                   "GITHUB_TOKEN": "host-token", "ANTHROPIC_API_KEY": "host-key", "DISPLAY": ":0"}
        sentinel = "csa-host-proc-secret-" + secrets.token_hex(8)
        hostile["CSA_HOST_PROC_SENTINEL"] = sentinel
        # Keep a real, high-numbered host PID alive; container PID namespaces can
        # start below the test runner's host PID and otherwise reuse its number.
        for _ in range(64):
            subprocess.run(["/bin/true"], check=True)
        host_process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", sentinel],
                                        env={**os.environ, "CSA_HOST_PROC_SENTINEL": sentinel})
        visible_host_pid = host_process.pid
        parent_pid = os.getpid()
        line = ("; ".join(checks) + f"; test ! -e /proc/{visible_host_pid} || exit 23; "
                f"test ! -r /proc/{visible_host_pid}/environ || exit 27; "
                f"test ! -r /proc/{visible_host_pid}/cmdline || exit 28; "
                f"! grep -a {shlex.quote(sentinel)} /proc/{parent_pid}/environ >/dev/null 2>&1 || exit 24; "
                "! env | grep -E 'SSH_AUTH_SOCK|GH_TOKEN|GITHUB_TOKEN|ANTHROPIC_API_KEY|DISPLAY' >/dev/null || exit 26")
        try:
            self.assertEqual(self.run_shell(line, env=hostile), 0)
        finally:
            host_process.terminate()
            host_process.wait(timeout=5)

    def test_egress_dns_https_and_host_loopback_denial(self):
        if not (Path("/usr/bin/curl").exists() or Path("/bin/curl").exists()):
            self.skipTest("curl is unavailable")
        listener = socket.socket()
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        from cli_subagents.sandbox.backends.network import host_addresses, host_nameservers
        host_ips = [value for value in host_addresses("/usr/bin/ip")
                    if ":" not in value and not value.startswith("127.")]
        routes = json.loads(subprocess.run(["ip", "-j", "-4", "route", "show", "default"],
                                           check=True, capture_output=True, text=True).stdout)
        gateway = next((item.get("gateway") for item in routes if item.get("gateway")), None)
        if not host_ips or not gateway:
            listener.close()
            self.skipTest("host LAN address or IPv4 gateway is unavailable")
        try:
            resolvers = host_nameservers()
            connected = json.loads(subprocess.run(["ip", "-j", "-4", "route", "show", "proto", "kernel", "scope", "link"],
                                                   check=True, capture_output=True, text=True).stdout)
            gateway_ip = __import__("ipaddress").ip_address(gateway)
            self.assertTrue(any(gateway_ip in __import__("ipaddress").ip_network(row["dst"], strict=False)
                                for row in connected if row.get("dst")), "default gateway must be on a connected subnet")
            gateway_targets = []
            for family in (4, 6):
                family_routes = json.loads(subprocess.run(["ip", "-j", f"-{family}", "route", "show", "default"],
                    check=True, capture_output=True, text=True).stdout)
                for row in family_routes:
                    host = row.get("gateway")
                    if not host:
                        continue
                    if family == 6 and ":" in host and not host.startswith("["):
                        host = f"{host}%{row.get('dev', '')}"
                    for port in (22, 53, 80, 443):
                        try:
                            with socket.create_connection((host, port), timeout=0.4):
                                gateway_targets.append([host, port])
                        except OSError:
                            pass
                    # Probe every conventional service port even when it is closed on the host;
                    # any open port is also captured above and exercises a real listener.
                    gateway_targets.extend([[host, port] for port in (22, 53, 80, 443)])
            targets = json.dumps([[host, port] for host in ["127.0.0.1", *host_ips]
                                  for port in (port,)] + gateway_targets +
                                 [[dns, port] for dns in resolvers for port in (80, 53)])
            probe = ("import json,socket,sys; targets=json.loads(sys.argv[1]); "
                     "dns=next(line.split()[1] for line in open('/etc/resolv.conf') if line.startswith('nameserver ')); "
                     "targets.append([dns,80]); "
                     "bad=[]; "
                     "\nfor host,port in targets:\n try:\n  s=socket.create_connection((host,port),timeout=1); s.close(); bad.append(host)\n "
                     "except OSError: pass\n"
                     "sys.exit(1 if bad else 0)")
            line = (f"getent ahosts api.github.com >/dev/null && "
                    f"python3 -I -c {shlex.quote(probe)} {shlex.quote(targets)} && "
                    "curl --connect-timeout 8 -fsS https://api.github.com/ >/dev/null")
            self.assertEqual(self.run_shell(line, Network.EGRESS), 0)
        finally:
            listener.close()


if __name__ == "__main__":
    unittest.main()
