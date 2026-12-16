# Sandbox

## Design: policy, backend, launcher and integration

Commands cross four interfaces. The policy layer describes writable workspaces,
protected names, read grants, secret denials and a network class (`none`,
`loopback`, `egress`; `proxy` is reserved). It contains no agent or MXC schema.
The backend translates that policy into an enforceable request and reports its
capabilities. Its `prepare` method returns serialized policy text and executor
arguments; it owns the format and flags. MXC on supported Windows is the first
backend.

The shared launcher accepts a policy and an argv command, owns the process tree,
passes through standard I/O and exit codes, and enforces timeout and parent
lifetime. It writes the backend request privately and removes it afterwards.
It never falls back to running an enabled command without containment.

An integration authorizes the original agent action and calls that launcher.
OpenCode's `shell.create.before` integration covers tools and direct shell
routes. Fixed-rule commands get loopback-only networking; reviewed commands get
egress. The gate and reviewers stay on the host. A private one-use request keeps
the authorization, command and network class together across the shell boundary;
the original command is data, encoded for the inner PowerShell process.

To add a backend, implement its capability check and policy translation, register
it, and test that unsupported policy classes fail closed. To add an integration,
translate its hook input into the shared policy/command interfaces and register
the hook before the agent can act. It must authorize every invocation, validate
its cwd without opening network paths, run `launcher.recover` on its request
folder before each authorization, and keep gate state outside command grants.
Neither addition changes
another backend or integration. Claude Code's opt-in main-session PowerShell
hook uses the same interfaces; Codex keeps its own sandbox.

On supported Windows, csa runs each OpenCode shell command in a fresh MXC
process container. OpenCode, its file tools, the review gate, reviewers and
`csa-parent` stay on the host with the user's normal state and logins. File tools
are limited by the gate's path rules; read jobs run no shell commands and get
no OS containment for their file reads.

## What is contained

| Integration | Protection |
|---|---|
| OpenCode `edit` | Every shell invocation goes through `shell.create.before`, authorization and the shared launcher. |
| OpenCode `read` | The gate denies shell commands, including shell-route invocations. File reads use gate rules. |
| OpenCode `full` | No gate or csa command sandbox; requires the user's explicit request. |
| Codex | Keeps its own Windows sandbox and approval modes. |
| Antigravity | Keeps `agy --sandbox` for edit jobs. |
| Claude Code main session | Opt-in PowerShell command containment; `block-bash` also denies the Bash tool and Monitor commands. csa workers keep their existing behavior. |

## Linux `inspect` access

The `inspect` access level gives a worker unrestricted shell commands with Linux
bubblewrap enforcing filesystem and process isolation. It is available for
Claude Code, OpenCode and Codex workers when bwrap user namespaces and a
user-mode network tool are available. Antigravity, non-Linux systems and
missing prerequisites fail closed. `csa doctor` reports the bwrap version,
user-namespace probe and pasta or slirp4netns availability.

Each job gets one private writable scratch directory under its job folder and
a private `/tmp`. The investigated checkout and `add_dirs` are read-only grants.
System directories remain read-only; the real home is covered by an empty
tmpfs, and only the checkout and selected toolchain directories are mounted
back read-only. Credential paths and secret files inside a grant are masked.
The read grant is refused if it overlaps a credential root. `/run` is a private
tmpfs, which hides the user D-Bus and keyring sockets, Docker and Podman
sockets, and other host services. `/proc` is new for the PID namespace and
`/dev` is freshly populated. The command environment is cleared and rebuilt
from `PATH`, locale, terminal and user identity variables. Only an optional
restricted `GH_TOKEN` from `[inspect] github_token_file` is added.

Codex replaces its namespace's `/tmp` with a private tmpfs, then restores only
explicit read grants and its inspect request directory from a temporary bind
of the host `/tmp`. The holding bind is detached after those paths are mounted,
so unrelated entries such as temporary SSH agent sockets are not visible. Its
outer workspace-write sandbox also retains its protected-name masks in scratch
as defense in depth against repository metadata or agent configuration created
there during a job.

The global Git config in scratch contains only `safe.directory`; system config,
credential helpers, URL rewrites and extra HTTP headers are disabled. `GH_CONFIG_DIR`
is empty. The only optional GitHub credential is `GH_TOKEN`. Shell commands
always run through the launcher. Claude and OpenCode deny host file-edit tools;
Codex denies every local tool except its shell and csa's parent channel. Claude
and OpenCode host file reads remain available after credential and secret path
checks. Only the csa parent MCP channel is enabled.

Masked secret files may appear as empty or unreadable placeholders inside a
granted directory. This is intentional: Git-compatible tools can probe common
credential paths without receiving the host file contents.

Network `none` leaves the new network namespace without egress. `loopback`
means the namespace's own loopback and never the host's loopback. `egress` uses
a fresh network namespace attached by pasta with `--no-map-gw`, or slirp4netns
with host-loopback disabled. Pasta's inbound and outbound TCP and UDP automatic
forwards are all disabled. Abstract Unix sockets are isolated by the network
namespace. If neither can configure the namespace, the command is denied.
`proxy` is rejected. DNS uses the configured resolver through the user-mode
network helper. Before a workload starts, csa installs blackhole routes for
private, local, link-local, multicast, reserved and host-interface addresses.
Before adding those blackholes, csa deletes every non-default connected route
installed by pasta or slirp and restores the default through its gateway with
an onlink route. This prevents a copied LAN prefix (including pasta's host
subnet or slirp's 10.0.2.0/24) from outranking the blackholes. The only route
exceptions are DNS and explicitly configured CIDRs. DNS uses pasta's dedicated
virtual address in the reserved `198.18.0.0/15` range; pasta intercepts DNS
queries there and forwards them to the real
upstream using `--dns-host`. The host resolver itself is never routable from
the workload. Slirp4netns uses its built-in DNS address `10.0.2.3`; its host
alias `10.0.2.2` remains blackholed. These virtual DNS routes preserve
resolution without opening TCP or other traffic to a LAN resolver or gateway.
`[inspect].allow_networks` can explicitly re-allow narrow CIDRs; it defaults
to an empty list. Linux `ip` and `nsenter` are required and missing tools fail
closed. In Codex's process-level namespace, csa installs the same routes
before starting Codex. The wrapper must retain its namespace capabilities
while it installs the resolver and routes. It then starts Codex through
util-linux `unshare --user --map-user=<host uid> --map-group=<host gid>`;
Codex runs mapped back to the real user without those capabilities, while
the network routes remain protected. csa resolves `unshare` to an absolute
executable and fails closed unless its help reports both mapping options.

Claude and OpenCode run their agent process on the host and start each shell
inside its own bwrap network namespace. Codex runs differently: csa starts the
Codex process itself inside a fresh pasta namespace, or an unshare/slirp4netns
namespace when pasta is unavailable. Pasta disables all automatic TCP and UDP
port forwarding and gateway mapping. Codex's PreToolUse hook carries a private
per-job marker; bwrap refuses the shared-network path without the matching
marker and uses `--share-net` so shell commands stay in Codex's csa-created
namespace. That avoids trying to attach a second network helper from inside
Codex's workspace-write sandbox.

Codex keeps its native workspace-write sandbox as an outer layer, with only
the per-job scratch folder writable. A job-scoped PreToolUse hook rewrites
shell calls to bwrap and denies other local tools. The hook updates a
scratch-relative working directory when Codex supplies one; the shared
request layer validates and translates it to the host scratch path. One-use
requests live in a separate per-job `inspect-requests`
folder writable to Codex but hidden from bwrap workloads. The launcher reads
the policy and backend from the per-job `inspect-policy.json` baseline and
rejects a request whose embedded policy differs. csa gives that launch an
isolated mount namespace with a private tmpfs `/tmp`; the host scratch is bind
mounted there as `/tmp/csa-work`, which is Codex's initial directory and its
only workspace root alongside `inspect-requests`. This path exists only in
the job's mount namespace. csa gives that launch an
empty per-job `CODEX_HOME` with only the account auth file linked for the host
Codex process. The hook bypass flag is limited to this isolated launch; user,
project and plugin hook sources are not loaded. If a system Codex hook source
is present, inspect is refused because the trust-bypass flag would apply to it
too. Codex's auth file remains readable by the host Codex process, but bwrap
does not mount the account home into shell commands.

The threat model includes malicious shell text trying to read credentials or
use host sockets, inherited provider tokens, process inspection, host loopback,
and writes outside scratch. The OS namespace and mounts enforce those limits.
Host file tools and privileged MCP servers are separate routes, so file tools
are denied for writes and credential paths and all MCP servers except
`csa-parent` are removed. Processes with host-level authority, kernel flaws,
or csa's trusted hook and launcher are outside this boundary.

Windows 11 24H2 build 26100.9278, 25H2 build 26200.9278 and later supported
releases can run the backend; the capability probe is authoritative. Linux and
macOS adapters are not enabled yet. MXC has bubblewrap and Seatbelt backends,
but their network and installation requirements need separate validation.

## Files and network

Commands can write the job's workspaces and their own disposable container temp.
Git metadata and agent/editor settings at workspace roots stay read-only or
are denied when missing, with a post-command check for newly planted names.
Existing nested agent settings and secret files are denied. Nested `.git`
directories and files are read-only, as are the gitdir and commondir referenced
by a worktree or submodule marker. The scan skips directory reparse points,
including junctions on Python 3.11, rather than following dependency-store loops.
Read grants cover installed toolchains, the Python runtime, csa's code and git
configuration. The command gets no grant to csa's job records, gate cache, log,
reviewer folders, policies, authorization requests or the user's agent logins.
The generated command environment keeps toolchain settings and omits provider
keys and agent credentials. Tool state and caches are redirected to container
temp; that state ends with the command.

csa's host Python runtime and the executor's directory stay read-only even when
installed inside a workspace. The host file-tool gate protects them too, so a
command cannot replace code that a later host launch will run.
OpenCode's host PATH excludes workspace directories and relative or empty
entries, so a command cannot plant a tool that a later host grep or glob runs.
Windows would also try the current folder (the workspace) first for a bare
program name: OpenCode's host environment sets `NoDefaultCurrentDirectoryInExePath`,
and csa looks up `claude`, `codex`, `agy`, `opencode`, `node` and `taskkill` only
in absolute PATH folders or the system folder.
The original tool PATH, including an activated workspace venv, is available only
to contained commands. Host timeout cleanup uses absolute Windows system tools.

| Network class | Behavior |
|---|---|
| `none` | No egress or host loopback. |
| `loopback` | No internet or LAN egress; host loopback is allowed for local test servers. Fixed-rule commands, including ordinary builds and tests, use this class. |
| `egress` | Internet egress and host loopback; requires fresh reviewer approval for each invocation. |
| `proxy` | Reserved; currently rejected. |

Loopback can reach services on this PC. A command-text rule cannot inspect test
code, but auto-approved test code still has its egress blocked by the OS policy.
The OS policy can't see past loopback, though: a local HTTP proxy (a VPN or
debugging proxy listening on 127.0.0.1) or a browser's remote-debugging port
forwards whatever a command sends it, so on a PC that runs one, loopback-only
commands can still reach the internet.
Package downloads and other changing commands need review. Files outside the
writable workspaces remain unwritable after reviewer approval.
Reviewer command verdicts are never cached because workspace scripts and package
lifecycle hooks can change between invocations. Reviewers are warned that readable Git
configuration may hold tokens in URL rewrites or `http.extraHeader`; reading
permissions do not authorize disclosure of those contents.

Node and other tools need drive-root enumeration to resolve paths. This exposes
names and sizes, not file contents; credential paths are denied. A read grant on
a whole drive would expose its contents, so csa refuses one. Background processes
end with their command, including when the command returns before a child exits.

MXC 1.0.1 can allow renaming an existing item onto a denied, absent protected
name. The shared launcher snapshots protected entries before each command and
checks them after the entire contained process tree has stopped. It checks every
writable root (cwd and additional directories), plus deeper protected names
explicitly named in the policy's read-only, denied or pinned paths. This uses
path checks, without scanning the workspace tree.

If a previously absent entry appears, csa fails the command and renames it into
a fresh sibling directory such as `.claude.csa-quarantine-<UTC time>-<random>/item`.
It preserves files, directories and links without deleting or overwriting them.
The error names the original and saved paths. Entries present at launch,
including `.git` files and dangling links, are left alone. If an entry cannot be
moved, csa reports that failure and tells you to move it aside before using git
or agents; it still tries to quarantine the other new entries.

The launcher checks after normal exit, command failure, its own timeout,
executor termination and parent-shell death while the launcher stays alive.
OpenCode's shell timeout or a runner timeout/cancel can forcibly kill the
launcher before its cleanup runs. Each launcher therefore writes its pre-command
snapshot to a private recovery record before the command starts and removes it
after its own check. A record left by a killed launcher is checked before the
next command authorization, and by the runner after its worker tree stops,
including timeout and cancel. Records of launchers that still run are left to
them. Check errors fail closed and keep the record; so does an entry that could
not be moved aside, so later commands keep failing until you move it. If the
runner and launcher both die, or the host stops, cleanup cannot run. These
checks also cannot prevent a concurrent host process from using
a planted path while the command is still running.

Each check covers only its command's own run. Protected entries the host creates
between commands, such as a reviewed and approved edit that creates `.vscode`, a
`git init` you run yourself, or Claude Code writing `.claude/settings.local.json`,
are left alone. An entry that appears while a command runs is treated as planted
by it, so avoid host changes to protected names during a command. After a killed
launcher, its record dates from that command's start, and entries created since
then are treated the same way. A bounded additional scan catches new nested `.git` markers down to
three directory levels below each writable root, including entirely new folders.
Each pass visits at most 1,024 directories and 20,000 entries, with a 48 KiB
snapshot budget so it fits alongside the gate policy. Complete prior
parent listings distinguish new folders from old unvisited ones. It skips links,
junctions, protected settings, quarantine folders and common dependency/build
trees (`node_modules`, `.venv`, `venv`, `__pycache__`, `target`, `dist`, `build`).
New repositories beyond those bounds remain unchecked. Existing nested Git
metadata is read-only. Existing
protected paths remain read-only under the backend policy. See the filesystem probes in the research
note for the underlying MXC limitation.

## Launching and failure handling

`launcher.execute(policy, command, backend, private_folder, parent_pid=...)` is
the common Python API. `Policy` carries paths and protections; `Command` carries
argv, cwd, the filtered environment, network class and timeout in seconds.
`BackendInfo` identifies a ready backend and its verified executable/probe.
The isolated script entry point consumes the integration's one-use request and
calls the same API. Commands are data: the Windows integration uses PowerShell
`-EncodedCommand`, and POSIX integrations can pass an argv shell command.
Commands whose encoded Windows argv would reach the 32,767 UTF-16 code-unit
limit fail with a clear error before a request is issued; split them or run a
workspace script.

The launcher starts the executor suspended, assigns its tree to a kill-on-close
Windows job, then resumes it. It checks the parent shell's process identity and
stops the container if the parent dies. Standard input/output/error and command
exit codes pass through. Exit 124 means timeout, 130 means the parent ended, and
125 means launcher setup or a protected-path check failed. A newly planted path
overrides the command's exit or timeout code with 125. Requests and backend
policies are private and removed after use; the runner removes leftovers after
a forcibly killed attempt.
An enabled sandbox never falls back to an uncontained command.

OpenCode's generated plugin registers the shell hook before unlocking the model.
Authorization uses the actual shell invocation, so it does not depend on a prior
tool event. Before awaiting authorization, the hook replaces the invocation with
a failing command; an error cannot leave the original command runnable.

## Installing and configuring

`csa setup` installs MXC and `csa update` verifies it. Tell the user before setup:
the pinned Microsoft release is about 540 MB to download once; csa verifies the
size, SHA-256 and Microsoft signatures, extracts only this architecture's
executables and DLLs (about 37 MB), and keeps them outside every writable grant.
`--no-sandbox` skips installation. csa never enables MXC telemetry or DACL
fallback. See the [research and sources](research/sandbox-choice.md).

```toml
[sandbox]
# enabled = false                    # opt out; on where Windows supports it
# path = "C:/tools/mxc/wxc-exec.exe"  # optional verified executor override
```

With `enabled = true`, unsupported systems and missing or broken executors fail
closed. With the key omitted, unsupported systems leave the integration off.
`csa doctor` shows the backend, version, signature/integrity checks, probe tier
and active integration. `enabled` remains the common switch; Claude's opt-in
settings use the same policy and launcher interfaces.

## Claude Code main sessions

The main-session sandbox is off by default, with no sandbox hooks installed.
When enabled, synchronous SessionStart and PreToolUse hooks skip csa worker sessions. Requires
Claude Code **2.1.295 or later**, which supports fail-closed `onFailure: "block"`
hooks, plus a working MXC installation on supported Windows.

```toml
[sandbox.claude]
mode = "powershell"  # or "block-bash"; default "off"
additional_dirs = ["C:/projects/shared"]  # absolute, existing folders
timeout_seconds = 120  # maximum per command; 1..86400
```

After setting the mode, run `csa setup` or `csa update`, then **restart Claude
Code**. These commands merge the three sandbox hooks (PreToolUse, SessionStart
and SessionEnd) into `settings.json` in `CLAUDE_CONFIG_DIR` or `~/.claude`, keeping
other settings and hooks and backing up changes. The plugin itself does not
install these hooks. `csa doctor` reports whether they are installed and match
the configured mode. To disable them, set `mode = "off"`, run `csa setup` or
`csa update` again, then restart Claude Code; only csa's sandbox hooks are removed.

`powershell` contains PowerShell tool commands. Bash keeps running normally, and
`csa doctor` warns that Bash is outside the sandbox. `block-bash` also denies the
Bash tool so the agent uses PowerShell, and Monitor commands, which run in Bash's
shell (a Monitor WebSocket source still works). Hooks installed before 0.2.26 don't
cover Monitor; run `csa update` once. Git Bash cannot start inside MXC, so it
cannot be translated transparently. If `[sandbox] enabled = false` conflicts with
an enabled Claude mode, PowerShell calls are denied until you fix the settings.
An unsupported host or broken backend also denies PowerShell. Bash still follows
the selected mode.

Start a **new session** after changing the mode or its roots. The first
SessionStart records the project cwd and configured additional directories in a
private host baseline. Claude's documented hook payload does not expose `--add-dir`
grants: mirror those folders in `additional_dirs`. That list grants only csa's
command sandbox access; configure Claude's own directory permissions separately.
Resuming a session keeps its original roots. Changing shell cwd never adds a
writable root. csa refuses profile, agent-state and drive-root grants as usual.

The hook encodes the original script as command data in a private one-use request
and replaces the tool command with the shared launcher. It returns no permission
allow decision; Claude still checks the rewritten invocation. Its permission
dialog therefore shows a launcher command, while the tool description remains
available. This integration does not classify or review the original script.
Networking is loopback-only for every contained command, so package downloads
are unavailable through this hook. File tools, MCP servers, other plugins and
Claude itself run on the host and are outside this command boundary.

The command's requested timeout, in milliseconds, is capped by `timeout_seconds`.
The launcher uses a kill-on-close process job and watches its parent shell.
Background tool calls retain that lifetime and timeout; detached children do not
survive the command. Tool state is redirected to container temp. Profiles and
PowerShell state do not persist between commands. A forcibly killed launcher may
miss its immediate quarantine check; the next command, resumed SessionStart or
SessionEnd runs it from the launcher's recovery record. Changes Claude, its file
tools or you make between commands are never quarantined. If Claude and the host
both stop, cleanup waits until the session is resumed. SessionEnd removes unused
requests; the session's roots and any unsettled record are retained for resume
under csa's private `claude-sandbox` folder.
Preparation itself has a 60-second hook deadline; startup errors or timeouts
block calls on a supported Claude version.

## Proposed domain allowlist

This is a design for a later release. `Network.PROXY` remains rejected and there
is no domain allowlist config key yet. A proxy setting alone would not filter
destinations.

MXC v1.0.1's [proxy-only networking contract](https://github.com/microsoft/mxc/blob/v1.0.1/docs/backends/process-container/networking.md#model-2-proxy-only-egress-recommended)
requires a separately running host proxy. A Python standard-library proxy can
bind an ephemeral port on exactly `127.0.0.1`, then pass its address through
`runtimeConfig.networkProxy`. The client policy must deny direct egress and use
the ProcessContainer proxy ingress mapping. For an unpackaged Python process,
there is no `allowedProxyPeer` identity; this uses MXC's weaker, identity-less
compatibility path. It needs request-aware capability validation and must not
fall back to unrestricted egress. Its ingress behavior differs from csa's current
loopback policy, so it needs a separate backend capability and live validation.

Proposed configuration would be `[sandbox.egress] allowed_domains = [...]`,
omitted by default. An explicit list would narrow reviewer-approved egress into
proxy-only traffic; an empty list would deny egress. Fixed-rule commands would
remain loopback-only. Claude's hook could opt into that same domain policy only
through an explicit separate network setting; its current default stays
loopback-only. An unsupported host would reject the request before execution.

The proxy should allow exact, normalized DNS hostnames, with explicit subdomain
rules if added later. It would accept bounded HTTP absolute-form requests and
HTTPS CONNECT to port 443, reject IP literals, userinfo, ambiguous authorities,
conflicting Host headers, upgrades and malformed framing, and close connections
after one HTTP request. CONNECT tunnels need byte limits, idle deadlines and a
fixed connection count. DNS results must all be public addresses; the proxy must
connect to an already validated address to prevent a second DNS lookup from
rebinding the destination. Private, loopback, link-local and metadata addresses
would be denied. Redirect destinations face a fresh hostname check. HTTPS
tunnels cannot inspect encrypted paths, request bodies, or prove that traffic
inside a permitted tunnel uses the declared application protocol; a domain rule
also cannot prevent disclosure to an allowed domain.

The launcher would own one proxy per command, use private random authentication
where client libraries support it, pass HTTP(S)_PROXY/NO_PROXY overrides into the
container, and terminate proxy connections with the contained process tree.
Other host processes could reach an identity-less proxy port, so its authority
must stay limited to that command's allowlist. Logs would contain destination
host, port and verdict only, never URL paths, headers or credentials. Tests need
fake transport coverage for parsing, DNS rebinding, redirects, IPv6, cancellation,
proxy death and limits, followed by real-MXC probes for direct TCP/UDP and
loopback bypass, CLI proxy support and WFP endpoint enforcement. This is enough
new networking and lifecycle work to defer under the current task's time budget.

## Compatibility and stage 1 migration

Git Bash cannot start in MXC ([microsoft/mxc#1061](https://github.com/microsoft/mxc/issues/1061)),
so Windows commands use PowerShell. Windows `taskkill.exe` can hang inside a
container; commands get csa's `taskkill.cmd` stand-in on PATH. OpenCode's own
shutdown runs outside and uses the normal host tools.

Use installed/local dependencies for builds without egress. Dotnet and Gradle
still need review because build daemons can reuse processes outside the command
container. The launcher disables MSBuild server reuse; .NET projects may also
need project-local NuGet settings or explicit source-control settings when they
are nested inside an ungranted repository. Pytest needs a local config when it
would otherwise search unreadable ancestor folders.

Stage 1's whole-worker wrapper, Bun view, config/instruction copies and per-project
OpenCode state isolation are removed. Existing stage 1 state folders are not
used or deleted, and their sessions are not automatically migrated. New jobs use
normal OpenCode state and stored provider logins. No reviewer broker is needed.
