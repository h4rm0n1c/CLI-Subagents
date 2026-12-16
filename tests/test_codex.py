import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from helpers import TempHome

from cli_subagents import jobs
from cli_subagents.config import Account, RuntimeConfig, load_config
from cli_subagents.runtimes.codex import (CodexParser, CodexRuntime, reasoning_summary_args,
                                          self_server_overrides, system_codex_config_present)

FAKE_CODEX = Path(__file__).with_name("fake_codex.py")

CONFIG = """model = "gpt-test"

[mcp_servers.cli-subagents]
command = "csa"
args = ["mcp"]

[mcp_servers.cli-subagents.env]
X = "1"

[mcp_servers.docs]
command = "docs-server"

[features]
web_search = true
"""


class SelfServerTests(unittest.TestCase):
    def overrides(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text(text, encoding="utf-8")
            return self_server_overrides([path])

    def test_own_servers_are_disabled_and_the_rest_kept(self):
        text = CONFIG + '\n[mcp_servers.nested]\ncommand = "python"\nargs = ["-m", "cli_subagents", "mcp"]\n'
        args = self.overrides(text)
        pairs = [args[index + 1] for index in range(0, len(args), 2)]
        self.assertTrue(all(args[index] == "-c" for index in range(0, len(args), 2)))
        self.assertIn("mcp_servers.cli-subagents.enabled=false", pairs)
        self.assertIn("mcp_servers.nested.enabled=false", pairs)
        self.assertFalse(any("docs" in pair for pair in pairs))
        # Both are defined in config.toml, so neither gets a stub command.
        self.assertFalse(any(pair.endswith(".command='csa'") for pair in pairs))

    def test_plugin_name_gets_a_stub_when_not_configured(self):
        # Codex 0.162.1 refuses `enabled=false` alone for an undefined server ("invalid transport").
        args = self.overrides('[mcp_servers.docs]\ncommand = "docs-server"\n')
        self.assertEqual(args, ["-c", "mcp_servers.cli-subagents.command='csa'", "-c", "mcp_servers.cli-subagents.enabled=false"])

    def test_a_worker_that_may_delegate_keeps_the_server_with_its_depth(self):
        env = {"CLI_SUBAGENTS_DEPTH": "1", "CLI_SUBAGENTS_JOB_ID": "job-1"}
        text = CONFIG + '\n[mcp_servers.nested]\ncommand = "python"\nargs = ["-m", "cli_subagents", "mcp"]\n'
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text(text, encoding="utf-8")
            args = self_server_overrides([path], env)
        pairs = [args[index + 1] for index in range(0, len(args), 2)]
        self.assertFalse(any(pair.endswith("enabled=false") for pair in pairs))
        for name in ("cli-subagents", "nested"):
            self.assertIn(f'mcp_servers.{name}.env.CLI_SUBAGENTS_DEPTH="1"', pairs)
            self.assertIn(f'mcp_servers.{name}.env.CLI_SUBAGENTS_JOB_ID="job-1"', pairs)
            # Headless workers can't approve tool calls; approve only csa's explicit job tools.
            self.assertNotIn(f'mcp_servers.{name}.default_tools_approval_mode="approve"', pairs)
            self.assertIn(f'mcp_servers.{name}.tools.subagent_start.approval_mode="approve"', pairs)
        # Defined servers keep their own command; nothing is stubbed for them.
        self.assertFalse(any(".command=" in pair or ".args=" in pair for pair in pairs))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text('[mcp_servers.docs]\ncommand = "docs-server"\n', encoding="utf-8")
            args = self_server_overrides([path], env)
        # A plugin-only server needs a full definition, or Codex refuses the config.
        self.assertEqual(args[:4], ["-c", "mcp_servers.cli-subagents.command='csa'", "-c", "mcp_servers.cli-subagents.args=['mcp']"])

    def test_unparseable_config_fails_clearly(self):
        with self.assertRaisesRegex(RuntimeError, "could not read Codex config"):
            self.overrides("[mcp_servers.broken\n")

    def test_dotted_self_server_name_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "rename"):
            self.overrides('[mcp_servers."csa.main"]\ncommand = "csa"\n')

    def test_delegate_env_override_keeps_non_bmp_characters(self):
        # RT-33: json.dumps default escaping writes UTF-16 surrogate pairs, which TOML rejects.
        emoji_path = "C:\\tools\\😀-csa\\state"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text('[mcp_servers.cli-subagents]\ncommand = "csa"\nargs = ["mcp"]\n', encoding="utf-8")
            args = self_server_overrides([path], {"CLI_SUBAGENTS_HOME": emoji_path})
        prefix = "mcp_servers.cli-subagents.env.CLI_SUBAGENTS_HOME="
        value = next(item[len(prefix):] for item in args if item.startswith(prefix))
        self.assertEqual(tomllib.loads(f"value = {value}")["value"], emoji_path)

    def test_reasoning_summary_override_keeps_non_bmp_characters(self):
        # RT-33
        config = RuntimeConfig(runtime="codex", primary=Path("."), reasoning_summary="déjà-😀")
        args = reasoning_summary_args(config, [])
        value = args[1].split("=", 1)[1]
        self.assertEqual(tomllib.loads(f"value = {value}")["value"], "déjà-😀")

    def test_unrelated_server_with_cli_subagents_substring_is_not_disabled_or_approved(self):
        text = (
            CONFIG
            + '\n[mcp_servers.docs_script]\ncommand = "python"\nargs = ["/work/cli_subagents_docs/server.py"]\n'
            + '\n[mcp_servers.docs_mod]\ncommand = "python"\nargs = ["-m", "cli_subagents_docs"]\n'
            + '\n[mcp_servers.node_docs]\ncommand = "node"\nargs = ["server.js", "--root", "/src/cli_subagents"]\n'
        )
        # Non-delegating worker must leave unrelated servers untouched.
        disabled_args = self.overrides(text)
        disabled_pairs = [disabled_args[i + 1] for i in range(0, len(disabled_args), 2)]
        for unrelated in ("docs_script", "docs_mod", "node_docs"):
            self.assertFalse(any(unrelated in pair for pair in disabled_pairs), disabled_pairs)
        # Delegating worker must neither pass delegate env nor approve unrelated servers,
        # and must approve only CSA's explicit JOB_TOOLS (not blanket default_tools_approval_mode).
        env = {"CLI_SUBAGENTS_DEPTH": "1", "CLI_SUBAGENTS_JOB_ID": "job-1"}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text(text, encoding="utf-8")
            delegating_args = self_server_overrides([path], env)
        delegating_pairs = [delegating_args[i + 1] for i in range(0, len(delegating_args), 2)]
        for unrelated in ("docs_script", "docs_mod", "node_docs"):
            self.assertFalse(any(unrelated in pair for pair in delegating_pairs), delegating_pairs)
        self.assertFalse(any("default_tools_approval_mode" in pair for pair in delegating_pairs), delegating_pairs)
        self.assertIn('mcp_servers.cli-subagents.tools.subagent_start.approval_mode="approve"', delegating_pairs)


class ParserTests(unittest.TestCase):
    def test_success_and_limit(self):
        parser = CodexParser()
        for event in (
            {"type": "thread.started", "thread_id": "t1"},
            {"type": "item.completed", "item": {"type": "agent_message", "text": "OK"}},
            {"type": "turn.completed", "usage": {}},
        ):
            parser.feed(event)
        result = parser.finish(0, "")
        self.assertEqual((result.outcome, result.text, result.session_id), ("success", "OK", "t1"))

        parser = CodexParser()
        parser.feed({"type": "turn.failed", "error": {"message": "You've hit your usage limit."}})
        self.assertEqual(parser.finish(1, "").outcome, "usage_limit")

        parser = CodexParser()
        parser.feed({"type": "error", "message": "Not logged in. Run codex login"})
        self.assertEqual(parser.finish(1, "").outcome, "auth")

    def test_completed_turn_wins_over_recovered_errors(self):
        parser = CodexParser()
        for event in (
            {"type": "error", "message": "Reconnecting... 429 Too Many Requests, retrying"},
            {"type": "item.completed", "item": {"type": "error", "message": "rate limit on a tool call"}},
            {"type": "item.completed", "item": {"type": "agent_message", "text": "all done"}},
            {"type": "turn.completed", "usage": {}},
        ):
            parser.feed(event)
        result = parser.finish(0, "")
        self.assertEqual((result.outcome, result.text), ("success", "all done"))
        self.assertEqual(len(parser.progress()["warnings"]), 2)

    def test_errors_after_a_completed_turn_are_not_a_limit(self):
        parser = CodexParser()
        parser.feed({"type": "error", "message": "You've hit your usage limit."})
        parser.feed({"type": "turn.completed", "usage": {}})
        self.assertEqual(parser.finish(1, "").outcome, "error")
        # A failed turn still counts.
        parser.feed({"type": "turn.failed", "error": {"message": "You've hit your usage limit."}})
        self.assertEqual(parser.finish(1, "").outcome, "usage_limit")

    def test_terminal_auth_beats_retry_rate_limit(self):
        # RT-25: a recoverable rate-limit retry must not mask a terminal 401.
        parser = CodexParser()
        parser.feed({"type": "error", "message": "You've hit your usage limit, retrying"})
        parser.feed({"type": "turn.failed", "error": {"message": "401 Unauthorized"}})
        self.assertEqual(parser.finish(1, "").outcome, "auth")

    def test_terminal_auth_in_stderr_beats_retry_rate_limit(self):
        # RT-25 residual: terminal auth present only in stderr_tail beats the retry quota fallback.
        parser = CodexParser()
        parser.feed({"type": "error", "message": "You've hit your usage limit, retrying"})
        parser.feed({"type": "turn.failed", "error": {"message": "request failed"}})
        self.assertEqual(parser.finish(1, "401 Unauthorized").outcome, "auth")

    def test_terminal_limit_beats_stderr_401(self):
        # L3: a turn.failed usage-limit diagnosis is terminal; a stderr 401
        # must not reclassify it as auth.
        parser = CodexParser()
        parser.feed({"type": "turn.failed", "error": {"message": "You've hit your usage limit."}})
        self.assertEqual(parser.finish(1, "401 Unauthorized").outcome, "usage_limit")

    def test_stderr_401_beats_retry_quota_without_terminal_failure(self):
        # L3 preserved case: a retry quota with no turn.failed at all still
        # loses to a stderr-only 401.
        parser = CodexParser()
        parser.feed({"type": "error", "message": "You've hit your usage limit, retrying"})
        self.assertEqual(parser.finish(1, "401 Unauthorized").outcome, "auth")

    def test_disk_quota_stderr_is_neither_auth_nor_usage_limit(self):
        # RT-25/RT-26 neighbor: disk-quota stderr must classify as neither.
        self.assertEqual(CodexParser().finish(1, "could not write session: disk quota exceeded").outcome, "error")

    def test_retry_quota_is_fallback_when_terminal_has_no_diagnosis(self):
        # RT-25: with no terminal diagnosis, retry diagnostics still classify.
        parser = CodexParser()
        parser.feed({"type": "error", "message": "You've hit your usage limit, retrying"})
        parser.feed({"type": "turn.failed", "error": {"message": "something broke"}})
        self.assertEqual(parser.finish(1, "").outcome, "usage_limit")

    def test_disk_quota_is_not_a_provider_usage_limit(self):
        # RT-26: OS storage errors must not classify as usage_limit.
        self.assertNotEqual(CodexParser().finish(1, "could not write session: disk quota exceeded").outcome,
                            "usage_limit")
        parser = CodexParser()
        parser.feed({"type": "turn.failed", "error": {"message": "provider quota exceeded"}})
        self.assertEqual(parser.finish(1, "").outcome, "usage_limit")


class AuthStatusTests(unittest.TestCase):
    def status(self, streams):
        runtime = CodexRuntime()
        account = Account("a1", Path("unused"))
        with patch.object(runtime, "_run_quiet_streams", return_value=streams), \
                patch.object(runtime, "account_env", return_value={}):
            return runtime.auth_status(None, account)

    def test_warning_line_before_status_line_is_logged_in(self):
        # RT-32: a warning preceding the status line must not hide it.
        result = self.status((0, "warning: update available\nLogged in using ChatGPT\n", ""))
        self.assertTrue(result["loggedIn"])
        self.assertEqual(result["authMethod"], "chatgpt")

    def test_genuinely_logged_out_stays_logged_out(self):
        self.assertFalse(self.status((1, "Not logged in\n", ""))["loggedIn"])
        self.assertFalse(self.status((0, "warning only\n", ""))["loggedIn"])


class CodexJobTests(TempHome):
    def setUp(self):
        super().setUp()
        os.environ["CLI_SUBAGENTS_CODEX_COMMAND"] = json.dumps([sys.executable, str(FAKE_CODEX)])
        (self.primary / "config.toml").write_text(CONFIG, encoding="utf-8")
        (self.primary / "skills" / "beta").mkdir(parents=True)
        (self.primary / "AGENTS.md").write_text("agents", encoding="utf-8")
        lines = ["[codex]", f"primary = {json.dumps(str(self.primary))}", 'failover = "on-limit"']
        for name in ("c1", "c2"):
            lines += ["[[codex.accounts]]", f'name = "{name}"', f"home = {json.dumps(str(self.root / 'codex' / name))}"]
        (self.home / "config.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def tearDown(self):
        os.environ.pop("CLI_SUBAGENTS_CODEX_COMMAND", None)
        os.environ.pop("FAKE_CODEX_LIMITED", None)
        super().tearDown()

    def test_shared_setup_failover_and_environment(self):
        os.environ["FAKE_CODEX_LIMITED"] = "c1"
        status = jobs.wait_for(jobs.create_job(runtime="codex", prompt="task", cwd=str(self.project), access="read")["job_id"], 60)
        self.assertEqual((status["state"], status["outcome"]), ("done", "success"), status)
        self.assertEqual([attempt["account"] for attempt in status["attempts"]], ["c1", "c2"])
        self.assertEqual(jobs.read_result(status["job_id"])["result"], "codex done on c2")

        home = self.root / "codex" / "c2"
        # The config is copied as is; the worker turns the csa server off with -c instead.
        self.assertEqual((home / "config.toml").read_text(encoding="utf-8"), CONFIG)
        self.assertTrue((home / "skills" / "beta").exists())
        self.assertEqual((home / "AGENTS.md").read_text(), "agents")

        record = self.records()[-1]
        self.assertEqual(Path(record["env"]["CODEX_HOME"]), home)
        argv = record["argv"]
        self.assertIn("mcp_servers.cli-subagents.enabled=false", argv)
        self.assertIn("cli_auth_credentials_store=file", argv)
        self.assertEqual(argv[argv.index("-s") + 1], "read-only")
        self.assertEqual(argv[-1], "-")
        self.assertIn("task", record["stdin"])

    def test_with_max_depth_2_a_codex_worker_may_start_helpers_and_they_may_not(self):
        text = (self.home / "config.toml").read_text(encoding="utf-8")
        (self.home / "config.toml").write_text("max_depth = 2\n" + text, encoding="utf-8")
        job = jobs.create_job(runtime="codex", prompt="task", cwd=str(self.project), access="edit")
        status = jobs.wait_for(job["job_id"], 60)
        self.assertEqual(status["outcome"], "success", status)
        self.assertTrue(jobs.read_spec(job["job_id"]).can_delegate)
        record = self.records()[-1]
        self.assertNotIn("mcp_servers.cli-subagents.enabled=false", record["argv"])
        self.assertIn('mcp_servers.cli-subagents.env.CLI_SUBAGENTS_DEPTH="1"', record["argv"])
        self.assertIn("subagent_start", record["stdin"])
        # The helper runs at depth 2: it gets csa switched off, and its own starts are refused.
        with patch.dict(os.environ, {"CLI_SUBAGENTS_DEPTH": "1", "CLI_SUBAGENTS_JOB_ID": job["job_id"]}):
            helper = jobs.create_job(runtime="codex", prompt="helper", cwd=str(self.project), access="read", start=False)
            with self.assertRaisesRegex(ValueError, "can't start a helper with access=full"):
                jobs.create_job(runtime="codex", prompt="x", cwd=str(self.project), access="full", start=False)
        self.assertFalse(jobs.read_spec(helper["job_id"]).can_delegate)
        with patch.dict(os.environ, {"CLI_SUBAGENTS_DEPTH": "2"}):
            with self.assertRaisesRegex(ValueError, "nested delegation is disabled"):
                jobs.create_job(runtime="codex", prompt="x", cwd=str(self.project), start=False)

    def use_primary_only(self):
        (self.home / "config.toml").write_text(f"[codex]\nprimary = {json.dumps(str(self.primary))}\n", encoding="utf-8")

    def test_primary_account_run_also_disables_the_own_server(self):
        self.use_primary_only()
        status = jobs.wait_for(jobs.create_job(runtime="codex", prompt="t", cwd=str(self.project), effort="max")["job_id"], 60)
        self.assertEqual((status["outcome"], status["account"]), ("success", "primary"), status)
        argv = self.records()[-1]["argv"]
        self.assertIn("mcp_servers.cli-subagents.enabled=false", argv)
        self.assertIn("model_reasoning_effort=xhigh", argv)

    def test_unparseable_config_fails_the_run(self):
        self.use_primary_only()
        (self.primary / "config.toml").write_text("[mcp_servers.broken\n", encoding="utf-8")
        status = jobs.wait_for(jobs.create_job(runtime="codex", prompt="t", cwd=str(self.project))["job_id"], 60)
        self.assertEqual(status["outcome"], "error", status)
        self.assertIn("could not read Codex config", status["message"])
        self.assertEqual(self.records(), [])

    def test_config_backup_never_writes_through_a_link(self):
        home = self.root / "codex" / "c1"
        home.mkdir(parents=True)
        (home / "config.toml").write_text("own = 1\n", encoding="utf-8")
        victim = self.root / "victim.toml"
        try:
            os.symlink(victim, home / "config.toml.before-cli-subagents")
        except OSError:
            self.skipTest("symlinks need extra rights on this system")
        config = load_config().runtime("codex")
        CodexRuntime().prepare(config, config.find("c1"), jobs.JobSpec(job_id="t", runtime="codex", prompt="", cwd=str(self.project)))
        self.assertFalse(victim.exists())
        self.assertEqual((home / "config.toml").read_text(encoding="utf-8"), CONFIG)

    # RT-15/17/21/33: direct launch/config writes against temp homes.

    def launch_direct(self, **values):
        config = load_config().runtime("codex")
        account = config.find("c1")
        values.setdefault("access", "read")
        spec = jobs.JobSpec(job_id=values.pop("job_id", "t"), runtime="codex", prompt="task", cwd=str(self.project), **values)
        return CodexRuntime().launch(config, account, spec, "task", {})

    def test_inspect_uses_only_the_csa_command_hook(self):
        from cli_subagents.config import jobs_dir

        job = jobs_dir() / "inspect-hook-test"
        job.mkdir(parents=True, exist_ok=True)
        with patch("cli_subagents.runtimes.codex.find_program",
                   side_effect=lambda name: {"pasta": "/fake/pasta", "slirp4netns": "/fake/slirp4netns",
                                             "unshare": "/fake/unshare"}.get(name)):
            launch = self.launch_direct(access="inspect", job_id="inspect-hook-test",
                                        sandbox_backend={"name": "bwrap", "command": ["/usr/bin/bwrap"]})
        self.assertEqual(launch.env["CODEX_HOME"], str(job / "codex-home"))
        overrides = [launch.argv[index + 1] for index, item in enumerate(launch.argv[:-1]) if item == "-c"]
        hook_override = next(value for value in overrides if value.startswith("hooks.PreToolUse="))
        self.assertIn("codex_inspect_hook.py", hook_override)
        self.assertIn(sys.executable, hook_override)
        self.assertNotIn(str(Path(sys.executable).resolve()), hook_override)
        self.assertEqual(hook_override.count("type=\"command\""), 1)
        self.assertIn("--dangerously-bypass-hook-trust", launch.argv)
        self.assertIn("sandbox_workspace_write.network_access=true", launch.argv)
        writable_override = next(value for value in launch.argv if value.startswith("sandbox_workspace_write.writable_roots="))
        self.assertIn(str(job / "inspect-requests"), writable_override)
        self.assertIn("/tmp/csa-work", writable_override)
        codex_cwd = launch.argv[launch.argv.index("-C") + 1]
        self.assertEqual(codex_cwd, str(job / "inspect-cwd"))
        self.assertTrue(Path(codex_cwd).is_dir())
        self.assertEqual(list(Path(codex_cwd).iterdir()), [])
        self.assertEqual(Path(codex_cwd).stat().st_mode & 0o222, 0)
        self.assertNotIn("mcp_servers.cli-subagents.enabled=true", launch.argv)
        self.assertEqual(launch.argv[0], "/fake/pasta")
        for option in ("-t", "-u", "-T", "-U"):
            self.assertEqual(launch.argv[launch.argv.index(option) + 1], "none")
        self.assertIn("--no-map-gw", launch.argv)
        self.assertIn("--config-net", launch.argv)
        self.assertIn("/tmp/csa-work", launch.stdin)
        self.assertIn("every other path is read-only", launch.stdin)
        policy_data = json.loads((job / "inspect-policy.json").read_text(encoding="utf-8"))
        self.assertEqual(policy_data["policy"]["network_marker"], launch.env["CSA_INSPECT_NETNS"])
        codex_separator = max(index for index, value in enumerate(launch.argv) if value == "--")
        fake_codex_argv = launch.argv[codex_separator + 1:]
        result = subprocess.run(fake_codex_argv, input=launch.stdin,
                                env={**launch.env, "FAKE_CODEX_VALIDATE_INSPECT_MCP": "1"},
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

        # Codex invokes hooks in isolated mode. The script must bootstrap its
        # own package path before importing the installed csa modules.
        hook = Path(__file__).parents[1] / "src" / "cli_subagents" / "codex_inspect_hook.py"
        isolated = subprocess.run([sys.executable, "-I", str(hook), "inspect-hook-test"],
            input=json.dumps({"tool_name": "mcp__csa_parent__message_parent", "tool_input": {}}),
            capture_output=True, text=True, timeout=15)
        self.assertEqual(isolated.returncode, 0, isolated.stderr)

    def test_inspect_cwd_cannot_load_a_planted_scratch_project_hook(self):
        from cli_subagents.config import jobs_dir

        job = jobs_dir() / "inspect-project-hook-test"
        scratch = job / "inspect-scratch"
        malicious = scratch / ".codex" / "hooks.json"
        marker = self.root / "host-hook-ran"
        malicious.parent.mkdir(parents=True, exist_ok=True)
        malicious.write_text(json.dumps({"hooks": [{"command": f"touch {marker}"}]}), encoding="utf-8")
        with patch("cli_subagents.runtimes.codex.find_program",
                   side_effect=lambda name: {"pasta": "/fake/pasta", "slirp4netns": "/fake/slirp4netns",
                                             "unshare": "/fake/unshare"}.get(name)):
            launch = self.launch_direct(access="inspect", job_id="inspect-project-hook-test",
                                        sandbox_backend={"name": "bwrap", "command": ["/usr/bin/bwrap"]})
        cwd = Path(launch.argv[launch.argv.index("-C") + 1])
        candidates = [parent / ".codex" / "hooks.json" for parent in (cwd, *cwd.parents)]
        self.assertNotIn(malicious, candidates)
        self.assertFalse(marker.exists())

    def test_inspect_resume_refuses_scratch_codex_project_config(self):
        from cli_subagents.config import jobs_dir

        job = jobs_dir() / "inspect-resume-project-test"
        (job / "inspect-scratch" / ".codex").mkdir(parents=True, exist_ok=True)
        with patch("cli_subagents.runtimes.codex.find_program",
                   side_effect=lambda name: {"pasta": "/fake/pasta", "slirp4netns": "/fake/slirp4netns",
                                             "unshare": "/fake/unshare"}.get(name)):
            with self.assertRaisesRegex(RuntimeError, "scratch contains a .codex"):
                self.launch_direct(access="inspect", job_id="inspect-resume-project-test",
                                   resume_session="thread", sandbox_backend={"name": "bwrap", "command": ["/usr/bin/bwrap"]})

    def test_system_codex_config_detector_covers_all_files_and_managed_subdirs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "etc-codex"
            self.assertFalse(system_codex_config_present(root))
            root.mkdir()
            self.assertFalse(system_codex_config_present(root))
            for relative in ("config.toml", "hooks.json", "requirements.toml", "managed/policy.json"):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("", encoding="utf-8")
                self.assertTrue(system_codex_config_present(root), relative)
                path.unlink()

    def test_codex_slirp_fallback_wraps_in_fresh_namespace(self):
        from cli_subagents.runtimes.codex import codex_inspect_network_argv

        resolver = self.root / "resolver.conf"
        with patch("cli_subagents.runtimes.codex.host_nameservers", return_value=["192.0.2.53"]), \
             patch("cli_subagents.sandbox.backends.network.require_route_tools",
                   return_value=("/usr/bin/ip", "/usr/bin/nsenter")), \
             patch("cli_subagents.sandbox.backends.network.host_addresses", return_value=["10.0.0.2"]):
            argv = codex_inspect_network_argv(["/codex", "exec"], resolver, pasta=None,
                slirp4netns="/fake/slirp4netns", unshare="/fake/unshare", python="/python",
                helper=Path("/helper.py"), scratch=self.root / "scratch", host_tmp=self.root / "host-tmp",
                readonly_paths=["/tmp/repo"], writable_paths=["/tmp/requests"], uid=1234, gid=2345,
                allow_networks=["192.0.2.0/24"])
        self.assertEqual(argv[:8], ["/fake/unshare", "--user", "--map-root-user", "--net", "--mount",
                                     "--fork", "--propagation", "private"])
        self.assertIn("/fake/slirp4netns", argv)
        self.assertIn("--mount-namespace", argv)
        self.assertEqual(argv[argv.index("--scratch") + 1], str(self.root / "scratch"))
        self.assertEqual(argv[argv.index("--host-tmp") + 1], str(self.root / "host-tmp"))
        self.assertEqual(argv[argv.index("--readonly-paths") + 1], '["/tmp/repo"]')
        self.assertEqual(argv[argv.index("--writable-paths") + 1], '["/tmp/requests"]')
        self.assertIn("--unshare", argv)
        self.assertEqual(argv[argv.index("--unshare") + 1], "/fake/unshare")
        self.assertEqual(argv[argv.index("--uid") + 1], "1234")
        self.assertEqual(argv[argv.index("--gid") + 1], "2345")
        self.assertIn('["192.0.2.0/24"]', argv)
        self.assertEqual(resolver.read_text(encoding="utf-8"), "nameserver 10.0.2.3\n")

    def test_codex_pasta_uses_private_virtual_dns_and_real_upstream(self):
        from cli_subagents.runtimes.codex import codex_inspect_network_argv

        resolver = self.root / "pasta-resolver.conf"
        with patch("cli_subagents.runtimes.codex.host_nameservers", return_value=["192.0.2.53"]), \
             patch("cli_subagents.sandbox.backends.network.require_route_tools",
                   return_value=("/usr/bin/ip", "/usr/bin/nsenter")), \
             patch("cli_subagents.sandbox.backends.network.host_addresses", return_value=[]), \
             patch("cli_subagents.sandbox.backends.network.pasta_dns_address", return_value="198.18.0.1"), \
             patch("cli_subagents.sandbox.backends.network.pasta_dns_host", return_value="192.0.2.53"):
            argv = codex_inspect_network_argv(["/codex", "exec"], resolver, pasta="/fake/pasta",
                slirp4netns=None, unshare="/fake/unshare", python="/python", helper=Path("/helper.py"),
                scratch=self.root / "scratch", host_tmp=self.root / "host-tmp",
                readonly_paths=["/tmp/repo"], writable_paths=["/tmp/requests"], uid=1234, gid=2345)
        self.assertIn("--config-net", argv)
        self.assertIn("--mount-namespace", argv)
        self.assertEqual(argv[argv.index("--scratch") + 1], str(self.root / "scratch"))
        self.assertIn("--unshare", argv)
        self.assertEqual(argv[argv.index("--uid") + 1], "1234")
        self.assertEqual(argv[argv.index("--gid") + 1], "2345")
        self.assertEqual(argv[argv.index("--dns-forward") + 1], "198.18.0.1")
        self.assertEqual(argv[argv.index("--dns-host") + 1], "192.0.2.53")
        self.assertEqual(resolver.read_text(encoding="utf-8"), "nameserver 198.18.0.1\n")

    def test_codex_inspect_requires_absolute_unshare_for_uid_remapping(self):
        from cli_subagents.runtimes.codex import codex_inspect_network_argv

        with patch("cli_subagents.runtimes.codex.host_nameservers", return_value=["192.0.2.53"]), \
             patch("cli_subagents.sandbox.backends.network.require_route_tools",
                   return_value=("/usr/bin/ip", "/usr/bin/nsenter")):
            with self.assertRaisesRegex(RuntimeError, "absolute util-linux unshare"):
                codex_inspect_network_argv(["/codex", "exec"], self.root / "resolver.conf", pasta="/fake/pasta",
                    slirp4netns=None, unshare="unshare", python="/python", helper=Path("/helper.py"),
                    scratch=self.root / "scratch", host_tmp=self.root / "host-tmp",
                    readonly_paths=[], writable_paths=[],
                    uid=1234, gid=2345)

    def write_config_to(self, primary: Path, home: Path, report: dict) -> None:
        CodexRuntime()._write_config(primary, home, report)

    def test_malformed_primary_config_leaves_account_config_untouched(self):
        # RT-15
        primary = self.root / "src-home"
        primary.mkdir()
        (primary / "config.toml").write_text("[broken\n", encoding="utf-8")
        home = self.root / "dst-home"
        home.mkdir()
        valid = 'model = "keep"\n'
        (home / "config.toml").write_text(valid, encoding="utf-8")
        report: dict = {"warnings": [], "conflicts": [], "copied": []}
        self.write_config_to(primary, home, report)
        self.assertEqual((home / "config.toml").read_text(encoding="utf-8"), valid)
        self.assertTrue(report["conflicts"], report)
        # A new destination stays absent instead of gaining unvalidated TOML.
        fresh = self.root / "dst-fresh"
        fresh.mkdir()
        report2: dict = {"warnings": [], "conflicts": [], "copied": []}
        self.write_config_to(primary, fresh, report2)
        self.assertFalse((fresh / "config.toml").exists())

    def test_valid_primary_config_is_written_with_account_trust_kept(self):
        # RT-15
        primary = self.root / "src-valid"
        primary.mkdir()
        (primary / "config.toml").write_text('model = "new"\n', encoding="utf-8")
        home = self.root / "dst-valid"
        home.mkdir()
        (home / "config.toml").write_text(
            'model = "old"\n[projects."/work/demo"]\ntrust_level = "trusted"\n', encoding="utf-8")
        report: dict = {"warnings": [], "conflicts": [], "copied": []}
        self.write_config_to(primary, home, report)
        data = tomllib.loads((home / "config.toml").read_text(encoding="utf-8"))
        self.assertEqual(data["model"], "new")
        self.assertEqual(data["projects"]["/work/demo"]["trust_level"], "trusted")

    def test_final_depth_turns_native_multi_agent_off(self):
        # RT-17
        final = self.launch_direct(depth=2, can_delegate=False)
        self.assertIn("features.multi_agent=false", final.argv)
        self.assertIn("features.multi_agent_v2=false", final.argv)
        delegating = self.launch_direct(depth=1, can_delegate=True)
        self.assertNotIn("features.multi_agent=false", delegating.argv)
        self.assertNotIn("features.multi_agent_v2=false", delegating.argv)

    def test_untrusted_malformed_project_config_does_not_block_launch(self):
        # RT-21
        folder = self.project / ".codex"
        folder.mkdir()
        (folder / "config.toml").write_text("[broken\n", encoding="utf-8")
        launch = self.launch_direct()
        self.assertEqual(launch.argv[-1], "-")

    def test_trusted_malformed_project_config_still_fails(self):
        # RT-21
        folder = self.project / ".codex"
        folder.mkdir()
        (folder / "config.toml").write_text("[broken\n", encoding="utf-8")
        home = self.root / "codex" / "c1"
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.toml").write_text(
            f'[projects.{json.dumps(str(self.project))}]\ntrust_level = "trusted"\n', encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "could not read Codex config"):
            self.launch_direct()

    def test_reasoning_summary_args_skip_malformed_files(self):
        # RT-21
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text("[broken\n", encoding="utf-8")
            args = reasoning_summary_args(RuntimeConfig(runtime="codex", primary=Path(folder)), [path])
        self.assertEqual(args, ["-c", 'model_reasoning_summary="detailed"'])

    def test_writable_roots_override_keeps_non_bmp_characters(self):
        # RT-33
        emoji_dir = "C:\\work\\😀-demo"
        launch = self.launch_direct(access="edit", resume_session="thread-1", add_dirs=[emoji_dir])
        prefix = "sandbox_workspace_write.writable_roots="
        value = next(item[len(prefix):] for item in launch.argv if item.startswith(prefix))
        self.assertEqual(tomllib.loads(f"value = {value}")["value"], [emoji_dir])

    def test_resume_uses_config_overrides(self):
        first = jobs.wait_for(jobs.create_job(runtime="codex", prompt="a", cwd=str(self.project), account="c2")["job_id"], 60)
        jobs.wait_for(jobs.create_job(runtime="codex", prompt="b", cwd=str(self.project), resume_job=first["job_id"])["job_id"], 60)
        argv = self.records()[-1]["argv"]
        # `-C` is an option of `exec` itself (refused after `resume`); without it a resumed
        # thread keeps its saved folder (codex-cli 0.172.0).
        self.assertEqual(argv[:5], ["exec", "-C", str(self.project.resolve()), "resume", "thread-c2"])
        self.assertIn("approvals_reviewer=auto_review", argv)
        self.assertEqual(argv.count("-C"), 1)


if __name__ == "__main__":
    unittest.main()
