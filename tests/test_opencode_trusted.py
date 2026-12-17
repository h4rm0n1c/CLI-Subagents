"""[opencode] trusted_mcp_servers, trusted_commands and trusted_read_paths."""

import json
from dataclasses import replace
from pathlib import Path
import unittest

from test_opencode_reviewer import GateBase
from test_opencode import OpenCodeHome

from cli_subagents import config as csa_config
from cli_subagents.config import RuntimeConfig


class ConfigTests(OpenCodeHome):
    def load(self, body: str):
        path = self.root / "csa-config.toml"
        path.write_text(body, encoding="utf-8")
        return csa_config.load_config(path)

    def test_trust_keys_parse_and_round_trip(self):
        config = self.load('[opencode]\ntrusted_mcp_servers = ["searxng", "ghidra-mcp-nvdriver/list_*"]\n'
                           'trusted_commands = ["python3"]\ntrusted_read_paths = ["/srv/research"]\n')
        runtime = config.runtime("opencode")
        self.assertEqual(runtime.trusted_mcp_servers, ("searxng", "ghidra-mcp-nvdriver/list_*"))
        self.assertEqual(runtime.trusted_commands, ("python3",))
        self.assertEqual(runtime.trusted_read_paths, ("/srv/research",))
        searches = self.load('[opencode]\ntrusted_search_commands = ["rg", "git grep"]\n').runtime("opencode")
        self.assertEqual(searches.trusted_search_commands, ("rg", "git grep"))
        # csa rewrites its config (accounts, setup); the policy must survive that.
        written = self.root / "rewritten.toml"
        csa_config.save_config(config, written)
        again = csa_config.load_config(written).runtime("opencode")
        self.assertEqual((again.trusted_mcp_servers, again.trusted_commands, again.trusted_read_paths),
                         (runtime.trusted_mcp_servers, runtime.trusted_commands, runtime.trusted_read_paths))

    def test_invalid_trust_entries_are_refused(self):
        for body in ('[codex]\ntrusted_mcp_servers = ["searxng"]\n',
                     '[opencode]\ntrusted_mcp_servers = "searxng"\n',
                     '[opencode]\ntrusted_mcp_servers = ["csa-parent"]\n',
                     '[opencode]\ntrusted_mcp_servers = ["/tool"]\n',
                     '[opencode]\ntrusted_commands = [""]\n',
                     '[opencode]\ntrusted_search_commands = ["grep"]\n',
                     '[codex]\ntrusted_search_commands = ["rg"]\n',
                     '[opencode]\ntrusted_read_paths = ["relative/folder"]\n'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.load(body)


class GateTrustTests(GateBase):
    def test_trusted_server_tools_are_approved_and_others_denied(self):
        self.write(trusted_mcp_servers=["csa-parent", "ghidra", "ghidra-mcp-nvdriver", "searxng/search*"])
        for tool in ("ghidra-mcp-nvdriver_list_programs", "ghidra_decompile_function", "searxng_search"):
            with self.subTest(tool=tool):
                self.assertEqual(self.review(tool, {})["decision"], "auto_approve")
        for tool in ("searxng_health",            # not matched by the tool glob
                     "macos7_search_corpus",       # server not trusted
                     "execute",                    # Code Mode stays denied
                     "ghidra"):                    # a bare server name is not a tool
            with self.subTest(denied=tool):
                self.assertEqual(self.review(tool, {})["decision"], "deny")
        self.assertEqual(self.calls(), 0)

    def test_longest_server_name_wins(self):
        self.write(trusted_mcp_servers=["ghidra", "ghidra-mcp-nvdriver"])
        log = Path(self.data["log"])
        self.review("ghidra-mcp-nvdriver_list_programs", {})
        action = json.loads(log.read_text().splitlines()[-1])
        self.assertIn("ghidra-mcp-nvdriver", json.dumps(action))
        self.assertNotIn('"ToolName": "mcp-nvdriver_list_programs"', json.dumps(action))

    def test_trusted_server_arguments_still_cannot_name_secrets(self):
        self.write(trusted_mcp_servers=["csa-parent", "ghidra"])
        answer = self.review("ghidra_import_program", {"path": str(self.root / ".ssh" / "id_rsa")})
        self.assertEqual(answer["decision"], "deny")

    def test_without_trust_the_default_gate_denies_mcp_tools(self):
        self.assertEqual(self.review("searxng_search", {"q": "x"})["decision"], "deny")

    def test_trusted_commands_run_in_edit_jobs_only(self):
        self.write(trusted_commands=["python3"])
        self.assertEqual(self.shell("python3 analyse.py")["decision"], "auto_approve")
        self.assertEqual(self.shell("python3 -I - <<'EOF'\nprint(1)\nEOF")["decision"], "auto_approve")
        # Anything else still goes to the (absent) reviewer and is denied.
        self.assertEqual(self.shell("perl analyse.pl")["decision"], "deny")
        # Fixed denials still win over trust.
        self.assertEqual(self.shell("python3 x.py " + str(self.root / ".ssh" / "id_rsa"))["decision"], "deny")
        self.write(access="read", trusted_commands=["python3"])
        self.assertEqual(self.shell("python3 analyse.py")["decision"], "deny")
        self.assertEqual(self.calls(), 0)

    def test_trusted_searches_allow_head_and_tail_only(self):
        self.write(trusted_search_commands=["rg", "git grep"])
        for line in ("rg -n 'foo$' src | head -20", "git grep -n -P '0x0*1_?0' origin/master -- src | tail -n 5",
                     "rg -l foo", "git -C /srv/repo grep -n x origin/master -- src | tail -n 2"):
            with self.subTest(line=line):
                self.assertEqual(self.shell(line)["decision"], "auto_approve")
        for line in ("rg foo | sh", "rg foo; id", "rg foo > out", 'rg "$(id)"', "rg --pre cat x", "git grep -nOless x",
                     "git grep --textconv x", "rg foo | xargs rm", "git -C /srv/repo -c core.pager=x grep y",
                     "git -c core.pager=x -C /srv/repo grep y", "git -C /srv/repo grep -O vi y", "rg foo 2>/dev/null"):
            with self.subTest(line=line):
                self.assertEqual(self.shell(line)["decision"], "deny")
        # Fixed denials still win, and read jobs get nothing.
        self.assertEqual(self.shell("rg key " + str(self.root / ".ssh" / "id_rsa"))["decision"], "deny")
        self.write(access="read", trusted_search_commands=["rg"])
        self.assertEqual(self.shell("rg foo")["decision"], "deny")
        self.assertEqual(self.calls(), 0)


class LaunchTrustTests(OpenCodeHome):
    def setUp(self):
        super().setUp()
        self.config.primary.mkdir(parents=True, exist_ok=True)
        (self.config.primary / "opencode.json").write_text(json.dumps({"mcp": {
            "searxng": {"type": "local", "command": ["searx-mcp"], "enabled": True},
            "macos7": {"type": "local", "command": ["macos7-mcp"], "enabled": True},
            "servers": {"ghidra-mcp-nvdriver": {"type": "remote", "url": "http://127.0.0.1:8087/mcp"}},
        }}), encoding="utf-8")
        self.config = replace(self.config, trusted_mcp_servers=("searxng", "ghidra-mcp-nvdriver/list_*"),
                              trusted_commands=("python3",), trusted_read_paths=("/srv/research",))

    def generated(self, launch):
        return json.loads(launch.env["OPENCODE_CONFIG_CONTENT"])

    def context(self, launch):
        _data, settings = self.plugin_settings(launch)
        return json.loads(Path(settings["context"]).read_text(encoding="utf-8"))

    def test_read_and_edit_jobs_get_trusted_servers_without_code_mode(self):
        for access in ("read", "edit"):
            with self.subTest(access=access):
                launch = self.launch(access=access)
                servers = self.generated(launch)["mcp"]["servers"]
                self.assertEqual(servers["searxng"]["command"], ["searx-mcp"])
                self.assertIs(servers["searxng"]["codemode"], False)
                self.assertEqual(servers["ghidra-mcp-nvdriver"]["url"], "http://127.0.0.1:8087/mcp")
                self.assertIs(servers["ghidra-mcp-nvdriver"]["codemode"], False)
                self.assertIs(servers["macos7"]["codemode"], False)  # untrusted calls remain denied by the gate
                context = self.context(launch)
                self.assertEqual(context["trusted_mcp_servers"],
                                 ["csa-parent", "searxng", "ghidra-mcp-nvdriver/list_*"])
                self.assertIn("/srv/research", context["read_paths"])
                self.assertEqual(context["trusted_commands"], ["python3"] if access == "edit" else [])
                _data, settings = self.plugin_settings(launch)
                self.assertIn({"action": "external_directory", "resource": "/srv/research/*", "effect": "allow"},
                              settings["permissions"])

    def test_inspect_gets_configured_read_only_mcp_tools_and_full_disables_code_mode(self):
        inspect_launch = self.launch(access="inspect", sandbox=True,
                                     sandbox_backend={"name": "bwrap", "command": []})
        inspect = self.context(inspect_launch)
        self.assertEqual(inspect["trusted_mcp_servers"],
                         ["csa-parent", "searxng", "ghidra-mcp-nvdriver/list_*"])
        self.assertEqual(inspect["trusted_commands"], [])
        self.assertNotIn("/srv/research", inspect["read_paths"])
        self.assertIs(self.generated(inspect_launch)["mcp"]["servers"]["searxng"]["codemode"], False)
        full = self.generated(self.launch(access="full"))["mcp"]["servers"]
        self.assertIs(full["searxng"]["codemode"], False)

    def test_without_policy_nothing_changes(self):
        self.config = RuntimeConfig(runtime="opencode", primary=self.config.primary)
        launch = self.launch(access="edit")
        servers = self.generated(launch)["mcp"]["servers"]
        self.assertEqual(sorted(servers), ["csa-parent", "ghidra-mcp-nvdriver", "macos7", "searxng"])
        self.assertTrue(all(entry["codemode"] is False for entry in servers.values()))
        self.assertEqual(self.context(launch)["trusted_mcp_servers"], ["csa-parent"])


if __name__ == "__main__":
    unittest.main()
