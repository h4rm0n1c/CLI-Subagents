"""Focused inspect policy, launcher and hook tests use only temporary fixtures."""

from __future__ import annotations

import json
import errno
import os
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
import subprocess
from unittest.mock import patch

from cli_subagents.config import _inspect_from, load_config
from cli_subagents import claude_inspect_hook, codex_inspect_hook
from cli_subagents.runtimes.base import ACCESS_LEVELS
from cli_subagents import cli
from cli_subagents.sandbox.backends import get_backend
from cli_subagents.sandbox.integrations import opencode
from cli_subagents.sandbox import launcher
from cli_subagents.sandbox.launcher import execute
from cli_subagents.sandbox.model import Command, Network, Policy, PolicyError, SandboxError
from cli_subagents.sandbox import policy as sandbox_policy
from cli_subagents.sandbox.backends.bwrap_exec import (_codex_scratch_source, _sandbox_cwd,
    main as bwrap_exec_main, prepare_runtime)
from cli_subagents.sandbox.integrations.inspect_command import request as inspect_request

FAKE_BWRAP = Path(__file__).with_name("fake_bwrap.py")
FAKE_PASTA = Path(__file__).with_name("fake_pasta.py")


class BwrapBackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.secret = self.repo / ".env"
        self.secret.write_text("dummy-secret", encoding="utf-8")
        self.fake = self.root / "fake-bwrap"
        self.fake.write_text(f"#!{sys.executable}\nimport runpy\nrunpy.run_path({str(FAKE_BWRAP)!r}, run_name='__main__')\n",
                             encoding="utf-8")
        self.fake.chmod(0o755)
        self.fake_pasta = self.root / "fake-pasta"
        self.fake_pasta.write_text(f"#!{sys.executable}\nimport runpy\nrunpy.run_path({str(FAKE_PASTA)!r}, run_name='__main__')\n",
                                   encoding="utf-8")
        self.fake_pasta.chmod(0o755)

    def tearDown(self):
        self.temp.cleanup()

    def test_policy_to_argv_and_environment_allowlist(self):
        token = self.root / "readonly-token"
        token.write_text("restricted-dummy-token\n", encoding="utf-8")
        denied = [str(self.secret), str(token)]
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], denied=denied,
                        inspect=True, token_file=str(token))
        hostile = {
            "PATH": "/usr/bin:/bin", "LANG": "C", "SSH_AUTH_SOCK": "/tmp/agent.sock",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/dbus", "AWS_SECRET_ACCESS_KEY": "host-secret",
            "ANTHROPIC_API_KEY": "host-key", "OPENAI_API_KEY": "host-key", "GH_TOKEN": "host-token",
            "GITHUB_TOKEN": "host-token", "DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0",
            "XDG_RUNTIME_DIR": "/run/user/1000", "TERM": "xterm",
        }
        command = Command(["/usr/bin/python3", "-I", "-c",
                          "import os,json;print(json.dumps(dict(os.environ)))"], str(self.repo), hostile,
                         Network.NONE, 10)
        record = self.root / "argv.json"
        env = {**os.environ, "FAKE_BWRAP_RECORD": str(record)}
        output_path = self.root / "stdout.txt"
        with patch.dict(os.environ, env), output_path.open("w+b") as stdout, patch("sys.stdout", stdout):
            code = execute(policy, command, {"name": "bwrap", "command": [str(self.fake)]}, self.scratch)
        self.assertEqual(code, 0)
        args = json.loads(record.read_text(encoding="utf-8"))
        self.assertIn("--unshare-all", args)
        self.assertIn("--new-session", args)
        self.assertIn("--die-with-parent", args)
        self.assertIn("--cap-drop", args)
        self.assertIn("--clearenv", args)
        self.assertIn("--tmpfs", args)
        self.assertIn("--ro-bind", args)
        self.assertIn(str(self.repo), args)
        # Fixture file and optional token are masked, even beneath a read grant.
        pairs = [(args[index + 1], args[index + 2]) for index, item in enumerate(args[:-2])
                 if item == "--ro-bind"]
        empty_sources = {source for source, _target in pairs if Path(source).name.startswith("empty-mask-")}
        self.assertEqual(len(empty_sources), 1)
        self.assertIn((next(iter(empty_sources)), str(self.secret)), pairs)
        self.assertIn((next(iter(empty_sources)), str(token)), pairs)
        inner = json.loads(output_path.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(inner["HOME"], "/tmp/csa-work/.csa/home")
        self.assertEqual(inner["CSA_SCRATCH"], "/tmp/csa-work")
        self.assertEqual(inner["GIT_CONFIG_GLOBAL"], "/tmp/csa-work/.csa/gitconfig")
        self.assertEqual(inner["GH_CONFIG_DIR"], "/tmp/csa-work/.csa/gh")
        self.assertEqual(inner["GH_TOKEN"], "restricted-dummy-token")
        for key in hostile:
            if key not in {"PATH", "LANG", "TERM", "GH_TOKEN"}:
                self.assertNotIn(key, inner)

    def test_grant_overlapping_credential_root_is_rejected(self):
        backend = get_backend("bwrap")
        policy = Policy([str(self.scratch)], readonly=[str(Path.home())], inspect=True)
        command = Command(["/bin/sh", "-c", "true"], str(self.scratch), {"PATH": "/bin"}, Network.NONE)
        with self.assertRaisesRegex(PolicyError, "overlaps a credential path"):
            backend.prepare(policy, command, [str(self.fake)], self.root / "policy.json")

    def test_custom_agent_git_and_cargo_credentials_are_denied(self):
        custom_codex = self.root / "custom-codex"
        custom_claude = self.root / "custom-claude"
        custom_csa = self.root / "custom-csa"
        custom_xdg = self.root / "custom-xdg"
        custom_data = self.root / "custom-data"
        cargo_home = self.root / "custom-cargo"
        for path in (custom_codex, custom_claude, custom_csa, custom_xdg, custom_data, cargo_home):
            path.mkdir()
        env = {"PATH": "/usr/bin:/bin", "CODEX_HOME": str(custom_codex),
               "CLAUDE_CONFIG_DIR": str(custom_claude), "CLI_SUBAGENTS_HOME": str(custom_csa),
               "XDG_CONFIG_HOME": str(custom_xdg), "XDG_DATA_HOME": str(custom_data),
               "CARGO_HOME": str(cargo_home)}
        expected = [custom_codex, custom_claude, custom_csa, custom_xdg / "git" / "credentials",
                    custom_data / "opencode" / "opencode.db", cargo_home / "credentials.toml"]
        roots = sandbox_policy.inspect_credential_roots(env)
        for item in expected:
            self.assertIn(str(item.resolve()), roots)
        policy = sandbox_policy.inspect_policy(str(self.scratch), [str(self.repo)], env)
        for item in expected:
            self.assertIn(str(item.resolve()), policy.denied)
        with self.assertRaisesRegex(PolicyError, "overlaps a credential path"):
            sandbox_policy.inspect_policy(str(self.scratch), [str(custom_codex)], env)

    def test_inspect_extra_read_roots_are_scanned_before_policy_returns(self):
        custom_codex = self.root / "host-tool-under-credentials"
        custom_codex.mkdir()
        with self.assertRaisesRegex(PolicyError, "overlaps a credential path"):
            sandbox_policy.inspect_policy(str(self.scratch), [str(self.repo)],
                {"PATH": "/usr/bin:/bin", "CODEX_HOME": str(custom_codex)},
                extra_read_roots=[str(custom_codex)])

    def test_claude_host_file_hook_denies_custom_codex_home(self):
        custom_codex = self.root / "custom-codex"
        custom_codex.mkdir()
        credential = custom_codex / "auth.json"
        credential.write_text("dummy", encoding="utf-8")
        with patch.dict(os.environ, {"CODEX_HOME": str(custom_codex)}):
            self.assertTrue(claude_inspect_hook._secret(str(credential), ""))

    def test_claude_host_file_hook_denies_proc_environment_and_descriptors(self):
        with patch.dict(os.environ, {"GH_TOKEN": "dummy-host-token"}):
            for path in ("/proc/self/environ", "/proc/self/cmdline", "/proc/self/fd/0", "/proc/self/mem",
                         f"/proc/{os.getpid()}/environ", f"/proc/{os.getpid()}/task/{os.getpid()}/fd/1"):
                with self.subTest(path=path):
                    self.assertTrue(claude_inspect_hook._secret(path, ""))

    def test_shared_codex_network_requires_the_matching_marker(self):
        backend = get_backend("bwrap")
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], inspect=True,
                        network_marker="job-marker")
        missing = Command(["/bin/true"], str(self.repo), {"PATH": "/bin"}, Network.EGRESS)
        with self.assertRaisesRegex(PolicyError, "missing its csa isolated-network marker"):
            backend.prepare(policy, missing, [str(self.fake)], self.root / "policy.json")
        command = Command(["/bin/true"], str(self.repo),
                          {"PATH": "/bin", "CSA_INSPECT_NETNS": "job-marker"}, Network.EGRESS)
        from cli_subagents.sandbox.backends.bwrap_exec import _shared_resolver
        resolver_text = _shared_resolver()
        prepare_runtime(self.root / "inspect-runtime", resolver_text)
        mask_alias = self.root / "marker-alias" / ".csa"
        mask_alias.mkdir(parents=True)
        real_mkstemp = tempfile.mkstemp

        def alias_mkstemp(*, prefix, dir):
            fd, physical = real_mkstemp(prefix=prefix, dir=mask_alias)
            return fd, str(Path(dir) / Path(physical).name)

        record = self.root / "argv.json"
        pasta_record = self.root / "pasta.json"
        policy_path = self.root / "marker-policy.json"
        request = backend.prepare(policy, command, [str(self.fake)], policy_path)
        policy_path.write_text(request.policy_text, encoding="utf-8")
        with patch.dict(os.environ, {"FAKE_BWRAP_RECORD": str(record), "FAKE_PASTA_RECORD": str(pasta_record)}), \
             patch("cli_subagents.sandbox.backends.bwrap._program",
                   side_effect=lambda name: str(self.fake_pasta) if name == "pasta" else None):
            with patch("cli_subagents.sandbox.backends.bwrap_exec._shared_resolver", return_value=resolver_text), \
                 patch("cli_subagents.sandbox.backends.bwrap_exec._codex_scratch_source", return_value="/tmp/csa-work"), \
                 patch("cli_subagents.sandbox.backends.bwrap_exec.tempfile.mkstemp", side_effect=alias_mkstemp), \
                 patch("sys.argv", ["bwrap_exec.py", str(policy_path)]):
                code = bwrap_exec_main()
        self.assertEqual(code, 0)
        self.assertIn("--share-net", json.loads(record.read_text(encoding="utf-8")))
        self.assertFalse(pasta_record.exists())

    def test_shared_codex_network_copies_parent_resolver(self):
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], inspect=True,
                        network_marker="job-marker")
        command = Command(["/bin/true"], str(self.repo),
                          {"PATH": "/usr/bin:/bin", "CSA_INSPECT_NETNS": "job-marker"}, Network.EGRESS)
        policy_path = self.root / "shared-policy.json"
        resolver_text = "# csa virtual resolver\nnameserver 198.18.0.1\noptions timeout:1\n"
        prepare_runtime(self.root / "inspect-runtime", resolver_text)
        alias_dir = self.root / "namespace-tmp" / ".csa"
        alias_dir.mkdir(parents=True)
        real_mkstemp = tempfile.mkstemp

        def alias_mkstemp(*, prefix, dir):
            fd, physical = real_mkstemp(prefix=prefix, dir=alias_dir)
            return fd, str(Path(dir) / Path(physical).name)

        request = get_backend("bwrap").prepare(policy, command, [str(self.fake)], policy_path)
        policy_path.write_text(request.policy_text, encoding="utf-8")
        with patch.dict(os.environ, {"FAKE_BWRAP_RECORD": str(self.root / "shared-argv.json")}), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._shared_resolver", return_value=resolver_text), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._nameservers",
                   side_effect=AssertionError("must not read host resolver in shared mode")), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._codex_scratch_source", return_value="/tmp/csa-work"), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.tempfile.mkstemp", side_effect=alias_mkstemp), \
             patch("sys.argv", ["bwrap_exec.py", str(policy_path)]):
            self.assertEqual(bwrap_exec_main(), 0)
        self.assertEqual((self.root / "inspect-runtime" / "resolv.conf").read_text(encoding="utf-8"), resolver_text)

    def test_shared_codex_launcher_writes_only_through_namespace_scratch_alias(self):
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], inspect=True,
                        network_marker="job-marker")
        command = Command(["/bin/true"], str(self.repo),
                          {"PATH": "/usr/bin:/bin", "CSA_INSPECT_NETNS": "job-marker"}, Network.EGRESS)
        resolver_text = "nameserver 198.18.0.1\n"
        prepare_runtime(self.root / "inspect-runtime", resolver_text)
        policy_path = self.root / "shared-policy.json"
        request = get_backend("bwrap").prepare(policy, command, [str(self.fake)], policy_path)
        policy_path.write_text(request.policy_text, encoding="utf-8")
        real_mkstemp = tempfile.mkstemp

        def alias_mkstemp(*, prefix, dir):
            self.assertEqual(Path(dir), policy_path.parent)
            return real_mkstemp(prefix=prefix, dir=dir)

        original_write_text = Path.write_text

        def deny_host_scratch_write(path, *args, **kwargs):
            if self.scratch in path.parents or path == self.scratch:
                raise OSError(errno.EROFS, "simulated Codex read-only host scratch", str(path))
            return original_write_text(path, *args, **kwargs)

        with patch.dict(os.environ, {"FAKE_BWRAP_RECORD": str(self.root / "shared-argv.json")}), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._shared_resolver", return_value=resolver_text), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._nameservers",
                   side_effect=AssertionError("must not read host resolver in shared mode")), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._codex_scratch_source", return_value="/tmp/csa-work"), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.tempfile.mkstemp", side_effect=alias_mkstemp), \
             patch.object(Path, "write_text", deny_host_scratch_write), \
             patch("sys.argv", ["bwrap_exec.py", str(policy_path)]):
            self.assertEqual(bwrap_exec_main(), 0)
        argv = json.loads((self.root / "shared-argv.json").read_text(encoding="utf-8"))
        bind_pairs = [(argv[index + 1], argv[index + 2]) for index, item in enumerate(argv[:-2]) if item == "--bind"]
        self.assertIn(("/tmp/csa-work", "/tmp/csa-work"), bind_pairs)
        self.assertNotIn("/.csa-inspect-scratch-source", argv)
        self.assertGreater(argv.index("--bind"), argv.index("--tmpfs"))
        mask_source = next(argv[index + 1] for index, item in enumerate(argv[:-2])
                           if item == "--ro-bind" and Path(argv[index + 1]).name.startswith("empty-mask-"))
        self.assertTrue(Path(mask_source).is_relative_to(policy_path.parent))

    def test_codex_scratch_alias_must_be_same_inode_as_policy_scratch(self):
        from types import SimpleNamespace
        directory = SimpleNamespace(st_mode=0o040700, st_dev=41, st_ino=902)
        with patch("cli_subagents.sandbox.backends.bwrap_exec.os.stat", side_effect=[directory, directory]):
            self.assertEqual(_codex_scratch_source(self.scratch), "/tmp/csa-work")
        different = SimpleNamespace(st_mode=0o040700, st_dev=41, st_ino=903)
        with patch("cli_subagents.sandbox.backends.bwrap_exec.os.stat", side_effect=[directory, different]):
            with self.assertRaisesRegex(RuntimeError, "does not match the policy scratch"):
                _codex_scratch_source(self.scratch)

    def test_launcher_never_writes_support_files_through_scratch_symlinks(self):
        hostile_target = self.root / "outside-target"
        hostile_target.write_text("untouched\n", encoding="utf-8")
        scratch_csa = self.scratch / ".csa"
        scratch_csa.mkdir()
        for name in ("gitconfig", "resolv.conf"):
            (scratch_csa / name).symlink_to(hostile_target)
        (scratch_csa / "home").symlink_to(hostile_target)
        (scratch_csa / "gh").symlink_to(hostile_target)
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], inspect=True)
        command = Command(["/bin/true"], str(self.repo), {"PATH": "/usr/bin:/bin"}, Network.NONE)
        policy_path = self.root / "policy.json"
        request = get_backend("bwrap").prepare(policy, command, [str(self.fake)], policy_path)
        policy_path.write_text(request.policy_text, encoding="utf-8")
        with patch.dict(os.environ, {"FAKE_BWRAP_RECORD": str(self.root / "argv.json")}), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._nameservers", return_value=[]), \
             patch("sys.argv", ["bwrap_exec.py", str(policy_path)]):
            self.assertEqual(bwrap_exec_main(), 0)
        self.assertEqual(hostile_target.read_text(encoding="utf-8"), "untouched\n")
        runtime_dir = self.scratch.parent / "inspect-runtime"
        self.assertFalse((runtime_dir / "gitconfig").is_symlink())
        self.assertFalse((runtime_dir / "resolv.conf").is_symlink())

    def test_pasta_attaches_to_bwrap_child_and_blocks_host_loopback_forwarding(self):
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], inspect=True)
        command = Command(["/bin/true"], str(self.repo), {"PATH": "/usr/bin:/bin"}, Network.EGRESS)
        record = self.root / "pasta.json"
        policy_path = self.root / "policy.json"
        with patch.dict(os.environ, {"FAKE_PASTA_RECORD": str(record),
                                    "FAKE_BWRAP_RECORD": str(self.root / "argv.json"),
                                    "FAKE_BWRAP_CHILD_PID": "87654"}), \
             patch("cli_subagents.sandbox.backends.bwrap._program",
                   side_effect=lambda name: str(self.fake_pasta) if name == "pasta" else None), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.require_route_tools",
                   return_value=("/usr/bin/ip", "/usr/bin/nsenter")), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.host_addresses", return_value=["192.0.2.2"]), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.pasta_dns_address", return_value="198.18.0.1"), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._nameservers", return_value=["192.0.2.53"]), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.install_routes"):
            request = get_backend("bwrap").prepare(policy, command, [str(self.fake)], policy_path)
            policy_path.write_text(request.policy_text, encoding="utf-8")
            with patch("sys.argv", ["bwrap_exec.py", str(policy_path)]):
                code = bwrap_exec_main()
        self.assertEqual(code, 0)
        bwrap_args = json.loads((self.root / "argv.json").read_text(encoding="utf-8"))
        pasta_args = json.loads(record.read_text(encoding="utf-8"))
        namespace_pid = int(pasta_args[-1])
        self.assertIn("--info-fd", bwrap_args)
        self.assertIn("--block-fd", bwrap_args)
        self.assertEqual(namespace_pid, 87654)
        self.assertIn("--no-map-gw", pasta_args)
        self.assertIn("--config-net", pasta_args)
        self.assertEqual(pasta_args[pasta_args.index("--dns-forward") + 1], "198.18.0.1")
        dns_host = pasta_args[pasta_args.index("--dns-host") + 1]
        self.assertEqual(dns_host, "192.0.2.53")
        resolver = (self.root / "inspect-runtime" / "resolv.conf").read_text(encoding="utf-8")
        self.assertEqual(resolver, f"nameserver {pasta_args[pasta_args.index('--dns-forward') + 1]}\n")
        for option in ("-t", "-u", "-T", "-U"):
            index = pasta_args.index(option)
            self.assertEqual(pasta_args[index + 1], "none")

    def test_setup_failure_kills_bwrap_before_block_fd_eof(self):
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], inspect=True)
        command = Command(["/bin/true"], str(self.repo), {"PATH": "/usr/bin:/bin"}, Network.EGRESS)
        event = self.root / "block-event.txt"
        policy_path = self.root / "policy.json"
        with patch.dict(os.environ, {"FAKE_BWRAP_BLOCK_EVENT": str(event), "FAKE_BWRAP_CHILD_PID": "self",
                                    "FAKE_PASTA_EXIT": "1", "FAKE_PASTA_RECORD": str(self.root / "pasta.json")}), \
             patch("cli_subagents.sandbox.backends.bwrap._program",
                   side_effect=lambda name: str(self.fake_pasta) if name == "pasta" else None), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.require_route_tools",
                   return_value=("/usr/bin/ip", "/usr/bin/nsenter")), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.host_addresses", return_value=[]), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.pasta_dns_address", return_value="198.18.0.1"), \
             patch("cli_subagents.sandbox.backends.bwrap_exec.pasta_dns_host", return_value="192.0.2.53"), \
             patch("cli_subagents.sandbox.backends.bwrap_exec._nameservers", return_value=["192.0.2.53"]):
            request = get_backend("bwrap").prepare(policy, command, [str(self.fake)], policy_path)
            policy_path.write_text(request.policy_text, encoding="utf-8")
            with patch("sys.argv", ["bwrap_exec.py", str(policy_path)]):
                self.assertEqual(bwrap_exec_main(), 125)
        self.assertEqual(event.read_text(encoding="utf-8").splitlines(), ["terminated"])

    def test_scratch_cwd_translation_and_read_grants(self):
        self.assertEqual(_sandbox_cwd(str(self.scratch), self.scratch), "/tmp/csa-work")
        subfolder = self.scratch / "subfolder"
        self.assertEqual(_sandbox_cwd(str(subfolder), self.scratch), "/tmp/csa-work/subfolder")
        self.assertEqual(_sandbox_cwd(str(self.repo), self.scratch), str(self.repo))

    def test_fail_closed_missing_tools_platform_and_proxy(self):
        backend = get_backend("bwrap")
        with patch("cli_subagents.sandbox.backends.bwrap._program", return_value=None):
            self.assertEqual(backend.availability(), (False, "bwrap is missing"))
        with patch("cli_subagents.sandbox.backends.bwrap.sys.platform", "darwin"):
            self.assertEqual(backend.availability(), (False, "bubblewrap inspect is available on Linux only"))
        with patch("cli_subagents.sandbox.backends.bwrap._program", side_effect=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None), \
             patch("cli_subagents.sandbox.backends.bwrap.subprocess.run", return_value=type("R", (), {
                 "returncode": 0, "stdout": "", "stderr": b""})()):
            self.assertIn("pasta or slirp4netns is missing", backend.availability()[1])
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], inspect=True)
        command = Command(["/bin/true"], str(self.repo), {"PATH": "/bin"}, Network.PROXY)
        with self.assertRaisesRegex(PolicyError, "proxy networking is not implemented"):
            backend.prepare(policy, command, [str(self.fake)], self.root / "policy.json")

    def test_runtime_network_none_cannot_write_outside_scratch(self):
        if not sys.platform.startswith("linux") or not Path("/usr/bin/bwrap").exists():
            self.skipTest("Linux bwrap is unavailable")
        policy = Policy([str(self.scratch)], readonly=[str(self.repo)], inspect=True)
        outside = self.root / "outside"
        command = Command(["/bin/sh", "-c", f"touch {outside}; printf ok > /tmp/csa-work/ok"],
                         str(self.repo), {"PATH": "/usr/bin:/bin"}, Network.NONE, 10)
        output_path = self.root / "stdout.txt"
        with output_path.open("w+b") as stdout, patch("sys.stdout", stdout):
            code = execute(policy, command, {"name": "bwrap", "command": ["/usr/bin/bwrap"]}, self.scratch)
        self.assertEqual(code, 0)
        self.assertTrue((self.scratch / "ok").exists())
        self.assertFalse(outside.exists())

    def test_linked_worktree_git_metadata_is_granted_read_only_and_git_works(self):
        repo = self.root / "main"
        worktree = self.root / "worktree"
        repo.mkdir()
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=Inspect Test", "-c",
                        "user.email=inspect@example.invalid", "commit", "--allow-empty", "-m", "initial"],
                       check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "inspect-worktree",
                        str(worktree)], check=True, capture_output=True)
        policy = sandbox_policy.inspect_policy(str(self.scratch), [str(worktree)], dict(os.environ))
        marker = worktree / ".git"
        metadata = sandbox_policy.git_dirs_of_worktree(marker, workspace=str(worktree))
        self.assertEqual(len(metadata), 2)
        self.assertTrue(set(metadata).issubset(set(policy.readonly)))
        self.assertTrue(any(str(Path(metadata[-1]) / "config") in item for item in policy.denied))
        if not sys.platform.startswith("linux") or not Path("/usr/bin/bwrap").exists():
            self.skipTest("Linux bwrap is unavailable")
        command = Command(["git", "log", "-1", "--format=%s"], str(worktree),
                          {"PATH": "/usr/bin:/bin"}, Network.NONE, 10)
        output = self.root / "worktree-output.txt"
        with output.open("w+b") as stdout, patch("sys.stdout", stdout):
            code = execute(policy, command, {"name": "bwrap", "command": ["/usr/bin/bwrap"]}, self.scratch)
        self.assertEqual(code, 0)
        self.assertEqual(output.read_text(encoding="utf-8").strip(), "initial")

    def test_backend_adds_verified_linked_worktree_metadata_for_direct_policy(self):
        repo = self.root / "main-direct"
        worktree = self.root / "worktree-direct"
        repo.mkdir()
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=Inspect Test", "-c",
                        "user.email=inspect@example.invalid", "commit", "--allow-empty", "-m", "initial"],
                       check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "inspect-direct",
                        str(worktree)], check=True, capture_output=True)
        policy = Policy([str(self.scratch)], readonly=[str(worktree)], inspect=True)
        command = Command(["git", "log", "-1"], str(worktree), {"PATH": "/usr/bin:/bin"}, Network.NONE)
        request = get_backend("bwrap").prepare(policy, command, [str(self.fake)], self.root / "policy.json")
        payload = json.loads(request.policy_text)
        metadata = sandbox_policy.git_dirs_of_worktree(worktree / ".git", workspace=str(worktree))
        self.assertTrue(set(metadata).issubset(set(payload["readonly"])))
        self.assertTrue(any(str(Path(metadata[-1]) / "config") in path for path in payload["denied"]))

    def test_namespace_routes_block_local_networks_and_limit_dns_exceptions(self):
        from cli_subagents.sandbox.backends import network

        calls = []
        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            result = type("Result", (), {})()
            if "default" in argv:
                result.stdout = ('[{"gateway":"fe80::1","dev":"tap0"}]' if "-6" in argv else
                                 '[{"gateway":"10.0.2.2","dev":"tap0"}]')
            elif "table" in argv:
                result.stdout = ('[{"dst":"fe80::/64","scope":"link","dev":"tap0"}]' if "-6" in argv else
                                 '[{"dst":"10.0.2.0/24","scope":"link","dev":"tap0"}]')
            else:
                result.stdout = "[]"
            return result
        network.install_routes("/usr/sbin/ip", dns=["198.18.0.1"], host_ips=["10.0.2.15"],
                               allow_networks=["192.168.69.8/32"], runner=run)
        route_calls = [argv for argv, kwargs in calls if "route" in argv]
        self.assertTrue(any("del" in argv and "10.0.2.0/24" in argv for argv in route_calls))
        self.assertTrue(any("replace" in argv and "default" in argv and "onlink" in argv for argv in route_calls))
        self.assertTrue(any("-6" in argv and "del" in argv and "fe80::/64" in argv for argv in route_calls))
        self.assertTrue(any("-6" in argv and "replace" in argv and "default" in argv and "onlink" in argv
                            for argv in route_calls))
        self.assertTrue(any("blackhole" in argv and "10.0.0.0/8" in argv for argv in route_calls))
        self.assertTrue(any("blackhole" in argv and "10.0.2.15/32" in argv for argv in route_calls))
        self.assertTrue(any("198.18.0.1/32" in argv and "via" in argv and "onlink" in argv for argv in route_calls))
        self.assertTrue(any("192.168.69.8/32" in argv and "via" in argv and "onlink" in argv for argv in route_calls))

    def test_pasta_dns_address_avoids_host_interface_networks(self):
        from cli_subagents.sandbox.backends import network
        result = type("Result", (), {"stdout": '[{"addr_info":[{"local":"198.18.0.5","prefixlen":24}]}]'})()
        routes = type("Result", (), {"stdout": '[{"dst":"198.18.1.0/24"}]'})()
        def run(argv, **kwargs):
            return routes if "route" in argv else result
        with patch("cli_subagents.sandbox.backends.network.subprocess.run", side_effect=run):
            self.assertEqual(network.pasta_dns_address("/usr/bin/ip"), "198.18.2.1")

    def test_network_isolation_fails_closed_without_namespace_tools(self):
        from cli_subagents.sandbox.backends import network
        with patch("cli_subagents.sandbox.backends.network.shutil.which",
                   side_effect=lambda name: None if name == "nsenter" else f"/usr/bin/{name}"):
            with self.assertRaisesRegex(PolicyError, "nsenter"):
                network.require_route_tools()

    def test_route_nsenter_uses_owner_userns_and_passes_its_fd(self):
        from cli_subagents.sandbox.backends import network

        nsenter = self.root / "fake-nsenter"
        record = self.root / "nsenter-calls.jsonl"
        nsenter.write_text(f"#!{sys.executable}\nimport json,os,sys\n"
                           "args=sys.argv[1:]\n"
                           "user=next(arg.split('=',1)[1] for arg in args if arg.startswith('--user='))\n"
                           "fd=int(user.rsplit('/',1)[1])\n"
                           "record={'argv':args,'owner_fd_open':os.path.exists(user)}\n"
                           "with open(os.environ['CSA_NSENTER_RECORD'],'a') as f: f.write(json.dumps(record)+'\\n')\n"
                           "command=args[args.index('--')+1:]\n"
                           "if 'show' in command:\n"
                           " if '-6' in command: print('[]')\n"
                           " elif 'default' in command: print('[{\"gateway\":\"10.0.2.2\",\"dev\":\"tap0\"}]')\n"
                           " else: print('[{\"dst\":\"10.0.2.0/24\",\"scope\":\"link\",\"dev\":\"tap0\"}]')\n",
                           encoding="utf-8")
        nsenter.chmod(0o755)
        original_open = os.open
        net_fd = original_open("/dev/null", os.O_RDONLY)
        owner_fd = original_open("/dev/null", os.O_RDONLY)
        def open_namespace(path, flags, *args, **kwargs):
            if path == f"/proc/{os.getpid()}/ns/net":
                return net_fd
            return original_open(path, flags, *args, **kwargs)
        with patch.dict(os.environ, {"CSA_NSENTER_RECORD": str(record)}), \
             patch("cli_subagents.sandbox.backends.network.os.open", side_effect=open_namespace), \
             patch("cli_subagents.sandbox.backends.network.fcntl.ioctl", return_value=owner_fd) as ioctl:
            network.install_routes("/fake/ip", dns=["198.18.0.1"], host_ips=[], allow_networks=[],
                                   nsenter=str(nsenter), target_pid=os.getpid())
        ioctl.assert_called_once_with(net_fd, 0xB701)
        calls = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(calls)
        for call in calls:
            argv = call["argv"]
            self.assertTrue(any(arg == f"--user=/proc/self/fd/{owner_fd}" for arg in argv))
            self.assertTrue(any(arg == f"--net=/proc/{os.getpid()}/ns/net" for arg in argv))
            self.assertIn("--preserve-credentials", argv)
            self.assertTrue(call["owner_fd_open"])


class InspectPlumbingTests(unittest.TestCase):
    def test_access_order_and_config_round_trip(self):
        self.assertEqual(ACCESS_LEVELS, ("read", "inspect", "edit", "full"))
        subparsers = next(action for action in cli.build_parser()._actions if isinstance(action, __import__("argparse")._SubParsersAction))
        access_action = next(action for action in subparsers.choices["run"]._actions if action.dest == "access")
        self.assertEqual(access_action.choices, ("read", "inspect", "edit", "full"))
        parsed = _inspect_from({"github_token_file": "/tmp/read-token", "toolchain_paths": ["/opt/tools"]})
        self.assertEqual(str(parsed.github_token_file), "/tmp/read-token")
        parsed = _inspect_from({"allow_networks": ["192.168.1.12/24"]})
        self.assertEqual(parsed.allow_networks, ["192.168.1.0/24"])
        with self.assertRaisesRegex(ValueError, "valid CIDRs"):
            _inspect_from({"allow_networks": ["not-a-network"]})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text('[inspect]\ngithub_token_file = "/tmp/read-token"\n', encoding="utf-8")
            with patch.dict(os.environ, {"CLI_SUBAGENTS_HOME": str(Path(folder) / "csa")}):
                config = load_config(path)
                self.assertEqual(config.inspect.github_token_file, Path("/tmp/read-token"))

    def test_claude_bash_rewrite_and_host_secret_read_denial(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            job = root / "job"
            job.mkdir()
            jobs = root / "jobs"
            jobs.mkdir()
            token = root / "restricted-token"
            token.write_text("dummy", encoding="utf-8")
            (job / "inspect-policy.json").write_text(json.dumps({"token_file": str(token)}), encoding="utf-8")
            with patch("cli_subagents.config.jobs_dir", return_value=jobs):
                # Create the job layout the hook resolves by ID.
                (jobs / "j").mkdir()
                (jobs / "j" / "inspect-policy.json").write_text(json.dumps({"token_file": str(token)}), encoding="utf-8")
                with patch("cli_subagents.claude_inspect_hook.request", return_value="/launcher request.json") as request:
                    result = claude_inspect_hook.handle({"tool_name": "Bash", "tool_input": {"command": "git status"},
                                                         "cwd": str(root)}, "j")
                request.assert_called_once()
                self.assertEqual(result["hookSpecificOutput"]["updatedInput"]["command"], "/launcher request.json")
                denied = claude_inspect_hook.handle({"tool_name": "Read", "tool_input": {"file_path": str(token)}}, "j")
                self.assertEqual(denied["hookSpecificOutput"]["permissionDecision"], "deny")
                denied = claude_inspect_hook.handle({"tool_name": "Read", "tool_input": {"file_path": str(jobs / "j" / "inspect-policy.json")}}, "j")
                self.assertEqual(denied["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertIsNone(claude_inspect_hook.handle({"tool_name": "Read", "tool_input": {"file_path": str(root / "public.txt")}}, "j"))
                self.assertEqual(claude_inspect_hook.handle({"tool_name": "Monitor", "tool_input": {}}, "j")["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_codex_hook_wraps_bash_and_rejects_other_tools(self):
        with patch("cli_subagents.codex_inspect_hook._host_cwd", return_value="/host/scratch/sub"), \
             patch("cli_subagents.codex_inspect_hook._request", return_value="wrapped") as request:
            result = codex_inspect_hook.handle({"tool_name": "Bash", "tool_input": {
                "command": "rg TODO", "workdir": "/tmp/csa-work/sub", "cwd": "/tmp/csa-work/sub"},
                "cwd": "/repo"}, "job")
        request.assert_called_once()
        self.assertEqual(result["hookSpecificOutput"]["updatedInput"]["command"], "wrapped")
        self.assertEqual(result["hookSpecificOutput"]["updatedInput"]["cwd"], "/tmp/csa-work/sub")
        self.assertEqual(result["hookSpecificOutput"]["updatedInput"]["workdir"], "/tmp/csa-work/sub")
        with patch("cli_subagents.codex_inspect_hook._host_cwd", return_value="/host/scratch"), \
             patch("cli_subagents.codex_inspect_hook._request", return_value="wrapped"):
            result = codex_inspect_hook.handle({"tool_name": "Bash", "tool_input": {
                "command": "pwd", "workdir": "/tmp/csa-work"}, "cwd": "/repo"}, "job")
        self.assertEqual(result["hookSpecificOutput"]["updatedInput"]["workdir"], "/tmp/csa-work")
        with patch("cli_subagents.codex_inspect_hook._host_cwd", return_value="/host/inspect-cwd"), \
             patch("cli_subagents.codex_inspect_hook._request", return_value="wrapped"):
            result = codex_inspect_hook.handle({"tool_name": "Bash", "tool_input": {"command": "pwd"},
                                                "cwd": "/host/inspect-cwd"}, "job")
        self.assertEqual(result["hookSpecificOutput"]["updatedInput"]["cwd"], "/tmp/csa-work")
        self.assertEqual(codex_inspect_hook.handle({"tool_name": "Read", "tool_input": {}}, "job")["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_codex_inspect_request_requires_and_preserves_only_its_marker(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            job = root / "job"
            job.mkdir()
            scratch, repo = job / "scratch", root / "repo"
            scratch.mkdir()
            repo.mkdir()
            policy = Policy([str(scratch)], readonly=[str(repo)], inspect=True, network_marker="expected-marker")
            (job / "inspect-policy.json").write_text(json.dumps({"policy": policy.to_dict(), "backend": {
                "name": "bwrap", "command": ["/usr/bin/bwrap"]}}), encoding="utf-8")
            with patch("cli_subagents.sandbox.integrations.inspect_command.jobs_dir", return_value=root):
                with self.assertRaisesRegex(PolicyError, "missing its csa isolated-network marker"):
                    inspect_request("job", "git status", str(repo), {"PATH": "/bin"}, 10)
                wrapped = inspect_request("job", "git status", str(repo),
                    {"PATH": "/bin", "CSA_INSPECT_NETNS": "expected-marker", "GH_TOKEN": "hostile"}, 10)
            request_args = shlex.split(wrapped)
            request_path = Path(request_args[request_args.index("--request") + 1])
            self.assertEqual(request_path.parent, job / "inspect-requests")
            data = json.loads(request_path.read_text(encoding="utf-8"))
            self.assertEqual(data["command"]["env"]["CSA_INSPECT_NETNS"], "expected-marker")
            self.assertNotIn("GH_TOKEN", data["command"]["env"])

    def test_launcher_uses_immutable_inspect_baseline_and_rejects_forgery(self):
        with tempfile.TemporaryDirectory() as folder:
            job = Path(folder) / "job"
            requests = job / "inspect-requests"
            requests.mkdir(parents=True)
            scratch = job / "scratch"
            scratch.mkdir()
            baseline_policy = Policy([str(scratch)], inspect=True).to_dict()
            backend = {"name": "bwrap", "command": ["/usr/bin/bwrap"]}
            (job / "inspect-policy.json").write_text(json.dumps({"policy": baseline_policy, "backend": backend}),
                                                      encoding="utf-8")
            command = Command(["/bin/sh", "-c", "true"], str(scratch), {}, Network.NONE).to_dict()
            good = requests / "good.json"
            good.write_text(json.dumps({"version": 1, "policy": baseline_policy, "command": command,
                                        "backend": {"name": "attacker"}}), encoding="utf-8")
            with patch.object(launcher, "execute", return_value=7) as execute_mock:
                self.assertEqual(launcher.consume(good), 7)
            self.assertEqual(execute_mock.call_args.args[:3],
                             (Policy.from_dict(baseline_policy), Command.from_dict(command), backend))

            forged = requests / "forged.json"
            weakened = {**baseline_policy, "workspaces": [str(job)]}
            forged.write_text(json.dumps({"version": 1, "policy": weakened, "command": command}), encoding="utf-8")
            with patch.object(launcher, "execute") as execute_mock:
                with self.assertRaisesRegex(SandboxError, "does not match its immutable baseline"):
                    launcher.consume(forged)
            execute_mock.assert_not_called()

    def test_launcher_consume_preserves_permission_and_readonly_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            request_path = Path(folder) / "request.json"
            request_path.write_text("{}", encoding="utf-8")
            for error_number, message in ((errno.EACCES, "Permission denied"),
                                          (errno.EROFS, "Read-only file system")):
                with self.subTest(errno=error_number), patch.object(
                        Path, "rename", side_effect=OSError(error_number, message)):
                    with self.assertRaisesRegex(SandboxError, f"errno {error_number}: {message}"):
                        launcher.consume(request_path)

    def test_inspect_request_translates_only_the_sandbox_scratch_cwd(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            job = root / "job"
            scratch, repo = job / "inspect-scratch", root / "repo"
            scratch.mkdir(parents=True)
            (scratch / "sub").mkdir()
            repo.mkdir()
            (job / "inspect-policy.json").write_text(json.dumps({
                "policy": Policy([str(scratch)], readonly=[str(repo)], inspect=True).to_dict(),
                "backend": {"name": "bwrap", "command": ["/usr/bin/bwrap"]},
            }), encoding="utf-8")
            with patch("cli_subagents.sandbox.integrations.inspect_command.jobs_dir", return_value=root):
                for cwd, expected in (
                    ("/tmp/csa-work", scratch),
                    ("/tmp/csa-work/sub", scratch / "sub"),
                    (str(scratch), scratch),
                    (str(repo), repo),
                ):
                    with self.subTest(cwd=cwd):
                        wrapped = inspect_request("job", "pwd", cwd, {"PATH": "/bin"}, 10)
                        request_args = shlex.split(wrapped)
                        request_path = Path(request_args[request_args.index("--request") + 1])
                        data = json.loads(request_path.read_text(encoding="utf-8"))
                        self.assertEqual(data["command"]["cwd"], str(expected))
                with self.assertRaisesRegex(PolicyError, "outside scratch and read-only"):
                    inspect_request("job", "pwd", "/tmp/csa-workX", {"PATH": "/bin"}, 10)

    def test_opencode_inspect_never_invokes_review_chain(self):
        # Integration policy path and shell preparation are exercised without a reviewer.
        with tempfile.TemporaryDirectory() as folder:
            context = Path(folder) / "context.json"
            scratch = Path(folder) / "scratch"
            repo = Path(folder) / "repo"
            scratch.mkdir()
            repo.mkdir()
            context.write_text(json.dumps({"version": 1, "workspaces": [str(scratch)], "sandbox": True, "access": "inspect", "command_sandbox": {
                "backend": "bwrap", "policy": Policy([str(scratch)], readonly=[str(repo)], inspect=True).to_dict(),
                "command_path": "/usr/bin:/bin"}}), encoding="utf-8")
            event = {"command": "echo hello", "cwd": str(repo), "timeout": 1000, "env": {"PATH": "/bin"}, "shell": "/bin/sh"}
            with patch("cli_subagents.opencode_review.run", side_effect=AssertionError("reviewer must not run")):
                result = opencode.prepare(event, context)
            self.assertIn("--request", result["command"])

    def test_codex_network_helper_installs_routes_before_mapped_unshare(self):
        from types import SimpleNamespace
        from cli_subagents.sandbox.backends import codex_netns

        with tempfile.TemporaryDirectory() as folder:
            resolver = Path(folder) / "resolv.conf"
            resolver.write_text("nameserver 198.18.0.1\n", encoding="utf-8")
            events = []
            argv = ["codex_netns.py", "--resolver", str(resolver), "--host-addresses", "[]",
                    "--allow-networks", "[]", "--scratch", "/job/scratch",
                    "--host-tmp", "/job/host-tmp", "--readonly-paths", "[]", "--writable-paths", "[]",
                    "--unshare", "/usr/bin/unshare", "--uid", "1234",
                    "--gid", "2345", "--", "/codex", "exec"]
            with patch.object(codex_netns.sys, "argv", argv), \
                 patch.object(codex_netns, "_mount_resolver"), \
                 patch.object(codex_netns, "_mount_private_scratch"), \
                 patch.object(codex_netns, "require_route_tools", return_value=("/fake/ip", "/fake/nsenter")), \
                 patch.object(codex_netns, "install_routes", side_effect=lambda *a, **kw: events.append("routes")), \
                 patch.object(codex_netns.subprocess, "run",
                              return_value=SimpleNamespace(stdout="--map-user --map-group")), \
                 patch.object(codex_netns.os, "execvpe",
                              side_effect=lambda path, args, env: events.append((path, args))):
                self.assertEqual(codex_netns.main(), 125)
            self.assertEqual(events[0], "routes")
            self.assertEqual(events[1][0], "/usr/bin/unshare")
            self.assertEqual(events[1][1], ["/usr/bin/unshare", "--user", "--map-user=1234",
                                             "--map-group=2345", "--", "/codex", "exec"])

    def test_codex_tmpfs_restores_only_explicit_tmp_grants_then_detaches_holder(self):
        from cli_subagents.sandbox.backends import codex_netns

        events = []
        holder = Path("/job/host-tmp")
        real_exists = Path.exists
        real_is_dir = Path.is_dir

        def exists(path):
            if str(path) in {"/job/host-tmp/granted/repo", "/job/host-tmp/requests"}:
                return True
            return real_exists(path)

        def is_dir(path):
            if str(path) == "/job/host-tmp/granted/repo":
                return True
            return real_is_dir(path)

        with patch.object(codex_netns, "_mount", side_effect=lambda *args: events.append(("mount", args))), \
             patch.object(codex_netns, "_umount_private", side_effect=lambda path: events.append(("detach", path))), \
             patch.object(Path, "exists", autospec=True, side_effect=lambda self: exists(self)), \
             patch.object(Path, "is_dir", autospec=True, side_effect=lambda self: is_dir(self)), \
             patch.object(Path, "mkdir", autospec=True,
                          side_effect=lambda self, **kwargs: events.append(("mkdir", str(self)))), \
             patch.object(Path, "touch", autospec=True,
                          side_effect=lambda self, **kwargs: events.append(("touch", str(self)))), \
             patch.object(Path, "rmdir", autospec=True,
                          side_effect=lambda self: events.append(("rmdir", str(self)))):
            codex_netns._mount_private_scratch("/job/scratch", str(holder),
                                               ["/tmp/granted/repo"], ["/tmp/requests"])
        mounts = [args for kind, args in events if kind == "mount"]
        self.assertIn((b"/tmp", b"/job/host-tmp", 4096), mounts)
        self.assertIn((b"tmpfs", b"/tmp", 2 | 4, b"tmpfs", b"mode=1777,size=256m"), mounts)
        self.assertIn((b"/job/scratch", b"/tmp/csa-work", 4096), mounts)
        self.assertIn((b"/job/host-tmp/granted/repo", b"/tmp/granted/repo", 4096), mounts)
        self.assertIn((None, b"/tmp/granted/repo", 4096 | 32 | 1, None, None), mounts)
        self.assertIn((b"/job/host-tmp/requests", b"/tmp/requests", 4096), mounts)
        self.assertFalse(any(b"ssh-agent" in arg for mount in mounts for arg in mount if isinstance(arg, bytes)))
        self.assertIn(("detach", "/job/host-tmp"), events)
        self.assertIn(("rmdir", "/job/host-tmp"), events)


if __name__ == "__main__":
    unittest.main()
