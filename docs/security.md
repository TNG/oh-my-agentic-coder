---
title: Security model
description: What omac protects against and how.
---

## What omac protects against

If you set `XDG_CONFIG_HOME`, omac's files are in `$XDG_CONFIG_HOME/omac` and not in `~/.config/omac`; read every `~/.config/omac` path on this page as that folder. See [A different config folder](./configuration.md#a-different-config-folder-xdg_config_home).

### Network

An agent with outbound network access can exfiltrate source code and send data to
unintended endpoints.

omac routes outbound TCP traffic through its own proxy. When the agent tries to
reach a host that is not in your allow list, a native dialog asks you to approve
or deny it — once, for the session, or permanently. If no dialog is available
(CI, headless server), the request is denied by default.

The agent can supply an intent reason for each request (via the sandbox API).
That text is displayed in the dialog but is sanitized before rendering:
markup characters and control sequences are stripped so the agent cannot forge
the dialog's own labels or add visual structure that could mislead the decision.

UDP and ICMP egress is blocked by a seccomp filter on Linux (in kernel-enforced
mode). The filter denies both the `socket(2)` calls that would create non-TCP
sockets (via a protocol-aware allowlist covering domain, type and protocol) and
the `io_uring` syscalls that could create a socket without going through
`socket(2)`; on macOS and in env-only mode, those protocols are not intercepted.

The same filter refuses Multipath TCP (MPTCP) sockets, because Landlock's port
rules apply to plain TCP sockets only. Creating one fails with "Protocol not
supported", as on a kernel without MPTCP, so a program that falls back to plain
TCP in that case, as Go programs do, keeps working. A program that requires
MPTCP cannot connect from inside the sandbox.

The filter also refuses TCP Fast Open on outgoing connections, where a program
sends data with the `MSG_FASTOPEN` flag instead of calling `connect(2)` first.
Such a send fails with "Operation not supported", as on a system with Fast Open
turned off, so a program that then connects the usual way keeps working.

The filter only accepts system calls made through the machine's native 64-bit
interface, because the same call has another number in the 32-bit interface and
would pass unchecked. A 32-bit program therefore does not run on Linux while
the filter is active, that is with `network.mode` `filtered` (kernel-enforced)
or `blocked`: the kernel stops it at its first system call, which a shell
reports as "Bad system call". Use a 64-bit build of the program. For the same
reason these two modes exist on x86-64 and arm64 only; on another processor
architecture omac refuses to start with them.

One port is pre-approved in the default profile: port 22 (SSH), to allow
standard git-over-SSH operations. Traffic to port 22 on any host bypasses the
proxy and is not subject to the domain allow/deny list.

Cloud instance-metadata endpoints (169.254.169.254, 100.100.100.200,
192.0.0.192, 169.254.170.2, fd00:ec2::254, metadata.google.internal,
metadata.azure.internal) are blocked unconditionally and cannot be approved
interactively. Any hostname resolving to a loopback, unspecified, link-local,
or metadata address is also blocked.

An IPv4 destination can also be named by an IPv6 address that embeds it.
For hard-deny checks, the proxy decodes the IPv4-mapped form (`::ffff:`
followed by the IPv4 address) and two supported NAT64 layouts:
`64:ff9b::/96` (RFC 6052) and `64:ff9b:1::/96`. Both `/96` layouts carry
IPv4 in their low 32 bits. A decoded public destination continues through
the normal hostname rules and prompt; it is not denied merely for using NAT64.

RFC 8215 allocates the broader local-use range `64:ff9b:1::/48`, not just
that second `/96`. Addresses outside the supported `/96` within this `/48`
are blocked unconditionally: their translation layout is unknown, so the
proxy cannot safely infer the destination from the low 32 bits. This
includes alternate prefixes such as `64:ff9b:1:fffe::/96`.

Address checks ignore any trailing `%zone` interface suffix, including on
native IPv6 metadata addresses such as `fd00:ec2::254%0`. Only the policy
copy is normalized. The admitted address and its interface zone remain
pinned for transport, so NAT64 traffic still uses the translator rather
than silently switching to a direct IPv4 connection.

`host.docker.internal` (the Docker bridge gateway, typically 172.17.0.1) is
not in the hard-deny set. It is a private RFC 1918 address and is subject to
the normal prompt or allow/deny policy. If you run Docker and want to
prevent the agent from reaching it, add it to `network.deny_domain`.

**Accepted gap, by design: private address ranges are not hard-denied.**
Only loopback, unspecified, link-local, cloud-metadata, and
unsupported local-use translation addresses (see above) are blocked unconditionally.
RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), carrier-grade NAT
(`100.64/10`), and IPv6 unique-local (`fc00::/7`) stay
subject to the normal prompt and allow/deny policy. A hard deny would make VPN
and corporate-internal hosts unreachable even after you allow them, for every
user behind a VPN. The accepted tradeoff is that a granted hostname can reach a
private address, including when its DNS answer changes after admission. omac
pins the resolved address and dials only that, and `network.deny_domain` blocks
specific internal hosts. Recorded as an accepted gap, not a defect to be
re-reported.

**Accepted gap, Linux only: kernel port rules cannot be scoped to an address.**
On Linux, kernel enforcement uses Landlock TCP rules, and those rules grant a
*port number*, not a port on a specific address: the rule engine has no
address dimension. Two grants are affected:

- The proxy port, which every filtered launch must grant so the agent can
  reach the proxy. The agent can also connect to that port on any other host
  address that happens to have something listening on it.
- Every port in `network.open_port` and any port a profile opens for local
  services, with the same reach.

This is a limitation of the kernel rule engine, not of omac's configuration:
no Landlock rule available today can scope a port grant to `127.0.0.1`. You
can compensate on the host side: a host firewall can restrict outbound TCP on
those ports to loopback, and avoiding `open_port` entirely removes that half of
the reach (the proxy port grant remains until the transport changes). The
planned fix is architectural: move the proxy transport to a Unix-domain
socket, which the mediation layer already supports end-to-end and which needs
no TCP port grant at all. `omac doctor` and `omac provenance --check` report
this reach as a low-severity finding for any profile that uses filtered
network mode with kernel enforcement. The launch itself stays silent, so the
gap is recorded here and surfaced by those audit commands rather than on
every start. Recorded as an accepted gap, not a defect to be re-reported.

### Filesystem

An agent with broad filesystem access can read SSH keys, cloud credentials, or
unrelated projects, and can write outside its intended scope.

omac gives the agent access only to what it needs:

- Your working directory (read and write).
- On macOS, every directory above the working directory and above each
  granted path, and your home directory, can be looked up (for example with
  `stat`) but not listed: `ls ~` and `ls ..` fail. Guessing a name still
  reveals whether it exists. In your home directory, `/bin/pwd -P` fails;
  the shell's built-in `pwd` works. The root directory `/` stays listable
  because every macOS program reads it at startup.
- The config directories the active harness requires. Each
  harness declares exactly which directories it needs; omac injects them at
  launch.
- Your development tools — compilers, package managers, and build systems
  such as Go, Rust's Cargo, and Node.js via nvm — are readable so the agent
  can compile and run code. These tools are installed in your home directory
  rather than system directories, so omac grants them explicitly. The full
  list is in the reference table below.

Even when you grant broader access, certain paths are always blocked:
`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, and `.env` /
`.envrc` files in the project, outside the skipped trees listed below.
Blocked means the agent can neither read nor change anything there, nor run
a program stored there, nor connect to a Unix socket there, such as the
GnuPG agent in `~/.gnupg`. This holds in every network mode.

You can block additional files by adding entries to
`filesystem.deny` in `~/.config/omac/sandbox-profiles/default.json` — for
example, `"*.key"` blocks all files ending in `.key` inside any directory the
agent can access, and an entry that contains `/`, or starts with `~` or
`$`, such as `"~/cache/.env"`, denies that exact path, even inside a
skipped tree. See
[Configuration](./configuration.md) for how to edit the
sandbox profile.

On macOS, a grant does not open a Unix socket that lies in a protected path.
To let the agent connect, also list each protected path that covers the socket
in `filesystem.override_deny`. Docker Desktop is the common case: its socket
is `~/.docker/run/docker.sock`, and `/var/run/docker.sock` is a link to it.
Both `~/.docker` and `/var/run/docker.sock` are protected, so the profile
needs both:

```json
"filesystem": {
  "override_deny": ["~/.docker", "/var/run/docker.sock"],
  "allow_unix_dir": ["~/.docker/run"]
}
```

`override_deny` removes the protection from the whole folder, not only from
the socket. Here the registry credentials in `~/.docker/config.json` become
readable as soon as another grant covers them, for example a grant for your
home folder. Grant only the socket's folder, as above. Keep in mind that the
Docker socket lets the agent start containers that mount any host folder
Docker can reach.

On Linux, a grant for a folder inside a protected path makes that folder
reachable without `override_deny`.

A protected path stays protected only while it keeps its path. If a grant
covers a folder above it, the agent can rename a folder in between, and the
files then sit at a path that nothing blocks. Example: with a grant for
`~/work` and `XDG_STATE_HOME=~/work/state`, renaming `~/work/state` moves
omac's logs out of the protection. Do not grant a folder above a protected
path.

On macOS a session cannot reach a file outside its grants under another name:
the sandbox refuses a hard link to a file the session may not read and write,
and a copy-on-write clone of a file it may not read.

The `.env` / `.envrc` scan covers your working directory, even when its name
is on the skip list below (unless the profile grants the workdir no access,
`workdir.access: "none"`), and every directory you grant explicitly, but it
skips large dependency, build, and cache trees:
`node_modules`, `.git`, `.hg`, `.svn`, `vendor`, `.venv`, `venv`,
`__pycache__`, `target`, `dist`, `build`, `out`, the package caches
`.gradle`, `.m2`, `.cargo`, `.rustup`, `.nvm`, `.npm`, `.yarn`,
`.pnpm-store`, `.conan2`, `.cache`, and `Library` (the skip matches any
folder named `Library`, on every platform, not only `~/Library` on macOS).
Those trees are not where dotenv secrets live, and walking them would make
launch scale with your whole home directory. A file inside a skipped tree is
not masked by the scan; keep dotenv files outside such trees, or deny the
file's path with `filesystem.deny`: on Linux this hides a file that exists
at launch, while one created later in the session stays readable; on macOS
the deny covers files created later too. This also applies when you grant
such a folder directly, unless it is your working directory, which the scan
covers while the profile grants it access. Folders inside a skipped tree
that you grant separately, your working directory included, are still
scanned, so a checkout inside a granted `build` folder keeps its `.env`
files masked. omac prints a `not scanning` notice for every granted folder
it drops this way. The default profile grants `~/.nvm` and `~/.rustup`, and
both names are on the skip list, so a launch on a machine with nvm or
rustup installed prints the notice for each of them. During terminal
launches the notices go to the sandbox log
(`$XDG_STATE_HOME/omac/sandbox.log`, default `~/.local/state/omac/sandbox.log`); those for granted folders the default
profile does not itself grant are also printed on the terminal before the
harness starts.

**Accepted gap: a granted symlink into a skip-named tree is dropped
too.** The match looks at the grant's symlink-resolved path, so the
notice names the granted path but quotes the skip-list name of the
folder the link points to, not the link's own name. One folder granted
under two spellings (a symlink alias and the real path) is announced
once per spelling. On macOS, an agent with write access to a granted
folder's parent can rename the folder to a case variant of a skip
name, and the next launch drops it from the scan; that write access
already allows moving the masked `.env` files themselves, so it grants
nothing new. Recorded as accepted gaps, not defects to be re-reported.

The scan also skips the Nix store (`/nix/store`), even when you grant it or
a folder that contains it. On NixOS every installed program lives there, so
granting it is how the agent gets to run them, and it is far too large to
list at launch. Nix makes everything in the store readable by every user on
the machine, so a secret there is not protected by hiding it.

Some directories have more files and folders than omac lists at launch
(1,000,000 per directory by default; `filesystem.deny_scan.max_entries` in
the [sandbox grants file](./configuration.md#sandbox-grants) changes it).
What happens then depends on the system:

- **Linux:** omac asks what to do, see below.
- **macOS:** launch goes ahead. Instead of listing the directory, a sandbox
  rule hides every file or folder in it whose name matches (for example any
  `.env`, however deep). This rule also covers the skipped trees above and
  files created during the session. omac notes the directory in the sandbox
  log. Upper and lower case count as the same, as on the macOS disk.

  The rule cannot be used in two cases, so omac asks what to do there as
  well: you made one such file readable with an absolute `override_deny` path
  inside that directory (the rule would hide it too), or a `filesystem.deny`
  pattern uses `[...]` or `\` (for example `*.[pk]em`).

When omac asks, you can choose:

- **continue scanning:** omac lists another 1,000,000 entries (or your
  `max_entries`) and asks again if that is still not enough.
- **start with incomplete protection:** the session starts, but a `.env` in
  the part omac did not list stays readable for the agent. Use this only if
  you know that part holds no secrets.
- **abort:** nothing starts. This is the default, also for an empty answer.
  Ctrl-C at the question aborts the same way.

Without a terminal, omac cannot ask and does not start; it prints how to
raise the limit or skip folders.

**During the session:** the masking omac sets up at launch cannot change
while the session runs, so a `.env` file created later is *not* masked.
The omac parent therefore re-scans the
same roots every 10 seconds and warns you when a new protected file
appears; the warning tells you that only a restart restores protection.
The watch does not re-scan a directory you started with incomplete
protection. If a directory outgrows the limit during the session, the
watch stops and says so; raise `max_entries` to keep it running.
The watch warns, it does not block or mask. Detections from one scan
arrive as one decision dialog, not one popup per file. It lists up to
eight paths and offers "Suppress warnings for this path" by exact path,
"Suppress warnings for all N files" for the whole batch (the label says
"(8 listed)" when the dialog showed only the first eight), and "Suppress
warnings for every file `<name>` under `<full path>`" for the session folder
or an explicitly selected parent folder. Choose one option at a time: after
suppressing warnings for one path or a filename under a folder, the dialog
reopens for any remaining files, so you can handle several paths in turn.
"Keep warning every time (default)"
is the first option, so pressing Enter keeps it. Keeping the
warning saves no exception: the file stays in the audit log and is listed
in the session-end report, and the dialog does not reopen for that path in
this session. Exact paths are stored in
`~/.config/omac/prefs.yaml` (`protected_watch_ignore`). A project choice
stores `{root, name}` under `protected_watch_project_ignores`, where
`root` is the selected folder. Selecting `repo/` covers existing and future
worktrees under `repo/.worktrees/`; selecting just `repo/.worktrees/A/`
leaves sibling worktrees unaffected. A parent-folder exception also covers
any other projects below that folder, so check the full path before selecting
it. There is no global basename exception. The file stays protected at launch and every detection is still
audited. The prefs file lives outside the sandbox, so the agent cannot
grant itself an exception. Concurrent sessions merge preferences under a
shared file lock so they cannot overwrite each other's choices.
If no dialog backend is installed, omac falls
back to the informational dialog and a desktop notification.

The session's own scratch folders do not get these warnings. omac creates
them when the session starts and deletes them when it ends: a temp folder
named `omac-sandbox-tmp-<n>`, which the agent sees as `TMPDIR`, and on
macOS a cache folder of the same name (see
[Temp and cache folders on macOS](#temp-and-cache-folders-on-macos)).
Detections there still reach the audit log; only the dialog and the
session-end line are skipped. Accepted gap: a program of your user that
runs outside a sandbox and knows the path can write into these folders.

The 10-second scan pauses while a decision dialog is open; a protected
file created then is caught on the next tick after it closes, except one
created and deleted while the dialog is open.

Folder choices come only from the session's launch path, never from `.git`
files or repository configuration. The session folder comes first, then its
parents, stopping before your home directory or the filesystem root. Only
the folder you explicitly select is saved. Worktrees outside that folder
are not covered, regardless of whether they share a Git repository. These
choices also work in non-Git projects. The exact-path and batch choices
remain available when no folder scope can be offered.

The end-of-session report collapses a burst to one summary line. Pass
`--verbose` to list every warning you kept; ignored files are not listed
because their warning was dismissed. The audit log always records one
event per path, including ignored files.

Directory timestamps come
from the filesystem's coarse clock, so a file created in the same clock
tick as a scan can share the previous scan's timestamp and slip past
that scan. The watch therefore lists any directory once more on the
next pass if its last scan fell within one timestamp tick; that catches
the hidden file, so a mid-session `.env` is detected within 10 seconds
on filesystems whose timestamps are no coarser than the two-second
re-check window. For coarser filesystems (some network mounts) you can
opt into a periodic full re-scan with
`sandbox.midsession_watch.full_pass_ticks: N` in the user config: it is
off by default, runs every Nth tick, and bounds that case at N × 10
seconds. `full_pass_concurrency` throttles that optional pass. A file
that appears and disappears between two scans is never detected.

On macOS, keychain files are also blocked: the keychain folders
(`~/Library/Keychains`, `/Library/Keychains`) and any file named
`*.keychain` or `*.keychain-db` anywhere, for example a CI signing keychain
in `/tmp`. Apple's read-only certificate store in `/System/Library/Keychains`
stays readable, because HTTPS clients need it to check certificates.

**Known limitation — two keychain gaps remain on macOS.** HTTPS clients such
as Copilot CLI need the macOS security service (`securityd`), so the sandbox
lets the agent talk to it. That service hands out the items of any unlocked
keychain whose file the agent can read, which leaves two gaps:

- A keychain stored outside the keychain folders under a name without the
  `.keychain` extension can be read while it is unlocked. It only exists if
  someone created it with an explicit path, such as
  `security create-keychain /tmp/plainname`.
- The agent can send the service other requests, for example to lock your
  keychains.

### Secrets

Integrations (GitHub, GitLab, Jira, email) need API tokens. If the agent holds
a token directly, a prompt injection can leak it.

omac keeps tokens on the host side of the boundary. They are stored in the OS
keychain (Keychain on macOS, Secret Service on Linux) and injected only into
the sidecar process for the relevant skill as an environment variable. The
agent calls that skill through the facade and never sees the actual token.

### Sidecar calls

A skill's sidecar runs on the host with the user's rights, so what the agent may ask it to do matters as much as what the agent can reach itself. A sidecar can declare its endpoints in `omac.yaml` (see [authoring](skills/authoring.md#approvals-which-routes-run-without-asking)).

- **Asks.** For a skill with an `approvals` block, the facade (the proxy between the sandbox and the sidecars) holds every request until the user answers a native dialog, except those the block declares `approval: none`. A route the author forgot to declare therefore asks. The declaration comes from the copy of the skill made at `omac register`, outside the sandbox, so the agent cannot weaken it by editing the project copy — but a `{name}` token in the description is filled in with that request's own query value, so the sentence the dialog shows is partly agent-supplied the same way the query itself already is (see [authoring](skills/authoring.md#approvals-which-routes-run-without-asking)). Only ASCII is decoded for readability: non-ASCII characters in the query, or in a value substituted into the description, stay percent-encoded, so a script that visually resembles Latin letters (a homoglyph) reaches the dialog as `%XX` instead of a plausible letter.
- **Answers.** The agent cannot create one: they come from the dialog only, "allow always" is stored under `~/.config/omac` (blocked in the sandbox), and no route reachable from the sandbox accepts an answer. Only "allow always" is stored; "for the session" and "deny everything from this skill" live in memory until `omac start` or `omac serve` stops, and a plain deny covers one request. In `omac serve`, a request that cannot be tied to a project is refused (503 `approval-unavailable`) and nothing is stored. The dialog does not name the project: for a user-global skill in `omac serve`, "allow always" covers every project, because one route serves them all. `omac approvals list` and `omac approvals revoke` manage stored answers.
- **Does not ask.** A skill without the block (`omac register` says so). Frames on an allowed WebSocket; removing or replacing the skill's route closes its open WebSocket connections. Shell commands and file edits, which the sandbox grants cover as before.
- **Not seen.** The dialog shows the method, path and query, not the body. An answer for one generic endpoint, such as a passthrough, therefore covers everything that endpoint can do.

## How isolation works

omac ships no kernel module or custom isolation layer. It uses security
primitives built into the OS so confinement is enforced by the kernel.

|  | macOS | Linux |
|--|-------|-------|
| Sandbox | Seatbelt (`sandbox-exec`) | bubblewrap + Landlock |
| Secret store | Keychain | Secret Service |
| Prompt dialog | AppleScript | zenity / kdialog |

## Sandbox access reference

The table below lists which paths, ports, and environment variables the sandbox
can and cannot access.

| Path, variable, or port grant | Access | Why |
|---|---|---|
| `<workdir>` | read + write | Your project files |
| Harness config dirs (e.g. `~/.claude`; in the default `global` data scope also `~/.local/share/opencode`, `~/.local/share/opentui` and `~/.local/state/opencode`) | read + write | The harness stores its state and credentials here; omac pre-creates declared first-use dirs (e.g. OpenCode's `opentui` tree-sitter grammar cache) before sandbox grant resolution |
| The workdir's data folder (`~/.local/share/omac/workdirs/<hash>/data`, below `$XDG_DATA_HOME` when set; `workdir` scope) | read + write | OpenCode's chats, logins, logs and prompt history. See [Application data](./configuration.md#application-data) |
| Other workdirs' data folders, and the host's `opencode` and `opentui` data folders (`workdir` scope) | **not granted**; a profile grant that reaches them stops the launch | A session must not reach the chats and running tasks of another workdir. In the default `global` scope the agent uses the host's data instead, so a session can read the chats of every project |
| The host's OpenCode state folder `~/.local/state/opencode`, and `$XDG_STATE_HOME/opencode` when that variable is set (`workdir` scope) | **blocked** (OpenCode harness), even if a profile grants it | It holds the prompts you typed in OpenCode outside omac and in other workdirs. In the default `global` scope the agent can read and change it. On Linux the folder is masked when it exists at launch |
| omac-managed tool cache (isolated from `~/.cache`; see [Cache](./advanced/cache.md)) | read + write | Build artifacts and downloaded packages; isolated from your host caches |
| Language toolchain binaries and managed runtimes (`~/.cargo/bin`, `~/go/bin`, `~/.nvm`, `~/.bun/bin`, `~/.rustup`, `~/.local/share/uv/python`) | read-only | So installed compilers, build tools, and uv-managed Python interpreters can run. A sandbox profile created before uv support lacks `~/.local/share/uv/python`; add it yourself (see [uv](./advanced/cache.md#uv)), omac doesn't update existing profiles |
| pnpm home (`~/.local/share/pnpm`, `~/Library/pnpm`) | read-only | So the agent can run `pnpm` at all: the `pnpm` executables, pnpm-installed global tools, and the `pnpm` store live here. |
| Shared skills dirs (`~/.config/agents/skills`, `~/.agents/skills`) | read-only | So the agent can read skill descriptions (`SKILL.md`) |
| Git config (`~/.gitconfig`, `~/.gitignore_global`) | read-only | Read commit settings and global ignores; write access would affect all your repos |
| System directories (`/usr`, `/bin`, `/lib`, `/etc`, …) | read-only | OS binaries and libraries needed to run any command (`bash`, `git`, `python`, …) |
| `$TMPDIR` (private per-launch folder; on macOS also a private cache folder of the same name) | read + write | Temporary files during the agent's work. On Linux a private tmpfs is mounted over `/tmp`, so nothing the agent writes there is visible on the host or to other sessions. On macOS the agent cannot read or change what host programs, skill sidecars and other sessions keep in `/tmp` and in your per-user temp and cache directory: both are closed except for `xcrun_db`, `omac-shims-<n>`, the facade socket and `/tmp/omac-pty-<random>`, listed below, and in one case a copy of your registry settings. See [Temp and cache folders on macOS](#temp-and-cache-folders-on-macos) |
| `xcrun_db` in your per-user temp directory (macOS) | read-only | The file in which macOS remembers where developer tools are installed. `/usr/bin/git`, `make`, `clang` and the other developer commands in `/usr/bin` read it on every call and print two error lines when they cannot. Under the default profile the agent cannot write it: those commands run the paths listed in it, also outside the sandbox |
| `omac-shims-<n>` in your per-user temp directory (macOS, one folder per session) | read-only | Holds the wrapper that makes a plain `mktemp` use `$TMPDIR`. omac puts the folder first on the session's `PATH` and deletes it when the session ends. Some calls bypass the wrapper, see [mktemp fails with "Operation not permitted"](./troubleshooting.md#mktemp-fails-with-operation-not-permitted-macos) |
| Facade socket (under `$XDG_RUNTIME_DIR/omac` on Linux, under `~/.local/state/omac/run` when that variable is unset; under `$TMPDIR/omac` on macOS) | connect | The socket the agent uses to reach skill sidecars; created by the facade at an unpredictable path the agent cannot pre-compute. The builtin sandbox runtime grants only the socket, not the folder around it, which also holds the sidecars' logs. A custom runtime definition (`sandbox.profiles` in `config.yaml`) that still passes `--read {{socket_dir}}` keeps that folder readable: remove the flag. On Linux without `XDG_RUNTIME_DIR`, a write grant that covers `~/.local/state/omac` hides the socket; omac warns at launch and `$OMAC_BASE` keeps working |
| `/tmp/omac-pty-<random>` (one folder per session) | read + write + connect (OpenCode harness) | OpenCode runs the agent's shell commands through a helper program that listens on a socket in this folder. omac creates the folder at launch, points OpenCode at it, and removes it when the session ends. If you set `OPENCODE_PTY_SOCKET_DIR` yourself, omac replaces it with this folder. If omac cannot create the folder, for example because `/tmp` is not writable for you, it warns and starts OpenCode without it; shell commands are then slow. A profile that opens all of `/tmp` for socket connections, or sets the network mode to open, lets other sandboxed sessions reach this folder too |
| `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, … | **blocked** | Sensitive credentials |
| `~/.npmrc` | **blocked**; registry addresses can be shared as a stripped copy | Usually holds an access token. See [Private package registries](./configuration.md#private-package-registries) |
| The host OpenCode service's `service.json` in `~/.config/opencode` and `~/.local/state/opencode` (also under `$XDG_CONFIG_HOME`, `$OPENCODE_CONFIG_DIR` and `$XDG_STATE_HOME` when set) | **blocked** (OpenCode harness) | Least privilege: these files hold the configuration and registration of the host's OpenCode v2 shared service. A sandboxed OpenCode v2 uses a private `service.json` in its own state folder instead, so the sandbox doesn't need the host's copies. Keeping them out of reach means a sandboxed session cannot read or change the host service's settings. The rest of `~/.config/opencode` stays read + write; for the state folder see above. On Linux the file is masked when it exists at launch |
| `/tmp/opencode-pty-<uid>` (`<uid>` is your numeric user id) | **blocked** | OpenCode's default folder for its shell helper (`opencode-pty`) socket. Helpers of OpenCode sessions running outside the sandbox listen here, and a session that could connect to one could run commands outside the sandbox. Only `filesystem.override_deny` lifts the block (see [Filesystem](#filesystem)). On Linux this matters only when a profile grants `/tmp`. Linux can only hide a folder that exists, so omac then creates this one (empty, for your user only) if it is missing and leaves it in place. The only other folder omac creates this way is its own data folder (`~/.local/share/omac`, below) |
| OpenCode Desktop's data folders (`~/Library/Application Support/ai.opencode.desktop` on macOS; `~/.config/ai.opencode.desktop` and `~/.local/share/ai.opencode.desktop` on Linux, also under `$XDG_CONFIG_HOME` and `$XDG_DATA_HOME` when set; the same for `ai.opencode.desktop.beta`. From Desktop 2.6: `~/Library/Application Support/rune-opencode` on macOS, `~/.local/share/rune-opencode` and `~/.config/rune-opencode` on Linux, also under `$XDG_DATA_HOME` and `$XDG_CONFIG_HOME` when set; the same for `rune-opencode.stable` and `rune-opencode.beta`) | **blocked** | They hold the passwords of every server OpenCode Desktop lists, including the ones `omac serve --for-opencode-desktop` adds, and omac's Desktop plugin. A session that could read them could connect to another project's OpenCode server and work there |
| `~/.config/omac`, and `$XDG_CONFIG_HOME/omac` when that variable is set (approval store, sandbox profiles, global registry) | **blocked** | The agent must not be able to forge skill approvals; protected in the baseline even under broader grants. Only `omac sandbox run` sets the CLI's diagnostic hint. Without it, for example under `no-sandbox-debug` or a custom runtime definition that runs another program, commands may report defaults if their configuration is hidden. The hint does not enforce filesystem access. |
| `~/.local/state/omac`, `$XDG_STATE_HOME/omac` when that variable is set, and on macOS `~/Library/Logs/omac` (sandbox log, audit trail) | **blocked** | The agent must not read or change the record of what sessions did; protected in the baseline even under broader grants |
| `~/.local/share/omac`, and `$XDG_DATA_HOME/omac` when that variable is set (the [application data](./configuration.md#application-data) of every workdir) | **blocked** in every data scope | It holds the chats and logins of all your workdirs. In the `workdir` scope the agent reaches only its own folder below it, and a profile grant that covers the whole folder stops the launch. In the default `global` scope such a grant does not stop the launch, but the folder stays hidden. Only `filesystem.override_deny` lifts the block. Linux can only hide a folder that exists, so omac creates it when a grant covers it. Linux also matches the path as written: if `~/.local/share` is a symlink and a profile grants its target, the folder is readable in the global scope |
| `.env` / `.envrc` files (including nested ones inside the project; dependency/cache trees are skipped) | **blocked** | Often contain secrets |
| `~/.cache`, `~/Library/Caches` (host cache roots) | **blocked** | Prevents cross-project cache poisoning; omac provides its own isolated cache |
| Files matching `filesystem.deny` patterns (e.g. `*.key`); an entry that contains `/`, or starts with `~` or `$`, denies that exact path | **blocked** | User-defined extra restrictions |
| `network.listen_port` | bind | TCP ports the agent may listen on. Entries are port numbers or inclusive ranges such as `"8000-8100"`, capped at 1000 ports per field; see [Granting port ranges](./configuration.md#granting-port-ranges). On macOS a list does not limit bind access to the named ports: any non-empty list permits binding any port and accepting connections on it |
| `network.allow_tcp_connect` | connect | Direct outbound TCP on those ports, to any host. Used for protocols the proxy cannot carry, such as SSH or database clients; the domain allow/deny list does not apply. Same entry syntax and 1000-port cap |
| `network.open_port` | bind + connect | Localhost ports the agent may both listen on and connect to; the broadest of the three port grants. On Linux a granted port also permits outbound connections to any host on that port (see the accepted gap under [Network](#network)), and on macOS a non-empty list permits binding any port and accepting connections on it. Single ports only, no ranges |
| Environment variables in `allow_vars` (`OMAC_*`, `HOME`, `PATH`, `LANG`, …) | passed through | Operational minimum |
| `OMAC_HIDDEN_CONFIG_DIRS` | injected by omac, even if matched by `deny_vars` | Lists omac's config folders hidden in the session so the CLI can explain why it refuses a command. Do not set it yourself. |
| Other inherited environment variables outside `allow_vars` (cloud secrets, `DOCKER_HOST`, `SSH_AUTH_SOCK`, …) | **stripped** | Not needed and potentially sensitive |

### Temp and cache folders on macOS

macOS gives every user one temp directory and one cache directory, both
below `/var/folders`. `getconf DARWIN_USER_TEMP_DIR` and
`getconf DARWIN_USER_CACHE_DIR` print them. Programs outside the sandbox
keep files there: host tools, skill sidecars and other omac sessions. A
session therefore gets one folder of its own in each directory:

| What the session gets | Example |
|---|---|
| Its temp folder, also set as `TMPDIR` | `/var/folders/ab/…/T/omac-sandbox-tmp-123` |
| Its cache folder, with the same name | `/var/folders/ab/…/C/omac-sandbox-tmp-123` |

From the rest of the two directories it reaches only `xcrun_db`, the
`omac-shims-<n>` folder and the facade socket, see the
[access table](#sandbox-access-reference). A direct `omac sandbox run` with
`filesystem.registry_config` can also read the copy of your registry settings
that omac makes for it (see
[Private package registries](./configuration.md#private-package-registries)).

omac creates the two folders at launch and deletes them when the session
ends, for every session in its own sandbox: `omac start`, `omac serve` and a
direct `omac sandbox run`. Without that sandbox (`--no-sandbox`,
`--sandbox no-sandbox-debug`, a custom runtime definition in `config.yaml`
that does not run `omac sandbox run`, or `omac serve --no-inner`, which starts
no harness) it creates one plain temp folder. There is then no cache folder,
the variable described next is not set, and omac closes nothing.

Some programs do not read `TMPDIR` but ask macOS for the temp or cache
directory, for example code that uses Apple's Foundation library, and the
module cache of clang and Swift. omac sets `DIRHELPER_USER_DIR_SUFFIX` to the
folder name, which makes macOS answer with the session's two folders.

Not every program follows that variable. A program signed with the hardened
runtime ignores it unless it has the entitlement
`com.apple.security.cs.allow-dyld-environment-variables`. Notarized
third-party programs are signed that way, so for them it depends on the
entitlement. The programs that ship with macOS ignore the variable on some
systems and follow it on others. A program that ignores it asks for your
per-user directories, which a session cannot write. To check a program, run
`codesign -dv --entitlements - "$(command -v <tool>)"`: `flags=…(runtime)`
without that entitlement means it ignores the variable.

Where the programs that ship with macOS ignore it, two effects are known:

- Plain `mktemp` works because omac puts a small wrapper first on `PATH`. See
  [mktemp fails with "Operation not permitted"](./troubleshooting.md#mktemp-fails-with-operation-not-permitted-macos)
  for the cases that bypass it.
- A developer command in `/usr/bin` prints a message for a tool it has never
  looked up before. See
  [Developer tools print an xcrun_db cache error](./troubleshooting.md#developer-tools-print-an-xcrun_db-cache-error-macos).

`swift build` is a case of its own: one of its steps runs without the two
variables and needs an option. See
[swift build fails in the sandbox](./troubleshooting.md#swift-build-fails-in-the-sandbox-macos).

If a session needs one folder that a host program keeps in your temp
directory, grant that folder alone: add its path to `filesystem.read` in your
sandbox profile, or to `filesystem.allow` if the session must write it.
`omac sandbox run --learn` does not suggest folders in a temp directory, so
this is a manual step.

To give sessions your whole temp and cache directory again, add the two paths
that the `getconf` commands above print to `filesystem.allow` in your sandbox
profile. A session then reads and changes the temp files of every program you
run, which is what the default prevents. That includes `xcrun_db`: the session
can change which programs `git`, `make` and `clang` start, also in a terminal
outside omac.

### OpenCode v2 model state

OpenCode v2 saves your selected model, recent models, favorites, and the
selected reasoning variant in `model.json` inside its state directory. `omac start`
gives every session a fresh, temporary state directory, so it copies
the host's file into the session before launch and copies it back after the
session exits. It skips the copy back when the session did not change the
file, so an untouched session cannot overwrite a newer host choice.
`service.json` is never copied.

This hand-off is a convenience, not an isolation boundary: a session can change
the model that later sessions in other workdirs start with. The session state
directory is writable for the agent, so omac treats `model.json` as untrusted:
it refuses to follow symlinks and only reads regular files. Without that check,
the agent could use the file as a link to make omac copy `~/.ssh/id_rsa` into
the session state or write session data into `~/.config/omac/approvals.json`.

If omac is killed before the copy back, the host file stays unchanged and only
the session's model change is lost.

## Self-authored skills

Skill sidecars run on your machine outside the sandbox. That is intentional,
because skills need to make network requests and access API credentials —
and those credentials must never reach the agent. But this creates a risk: 
the agent can write files in your working directory, including the skill 
source folders.
If omac simply ran whatever skill code it found there, a malicious agent 
could write a skill, get it spawned, and use it to read your SSH keys or 
exfiltrate data.

omac prevents this with an approval store at `~/.config/omac/approvals.json`.
A skill can only run if it has been explicitly approved by a human running
`omac register` in a real terminal, or by the marketplace sidecar after
installing a skill. The sandbox never mounts `~/.config/omac`, so the agent
cannot create or modify approvals itself.

Skill names and descriptions shown during `omac register` and in the agent's
system prompt are sanitized before display. Characters that could change how
the text is displayed, such as terminal escape sequences or right-to-left
overrides, are removed, along with markdown structure characters. Folders whose
names are not valid skill names (only lowercase letters, digits and `-`) are
ignored at discovery. So a skill directory with a hostile name cannot inject
fake instructions into the approval output or the system prompt, nor make text
display in a different order than it is stored (for example, a right-to-left
override that shows `invoice<U+202E>fdp.exe` as `invoiceexe.pdf`).

Each approval is tied to a specific version of the skill's code via a bundle
hash. If the skill's files change after approval, the hash no longer matches
and the spawn is refused. The agent cannot sneak in modified code by editing a
skill after it was approved. At approval time, the skill directory is frozen
into a host-only snapshot; the sidecar is always spawned from that snapshot,
never from the still-agent-writable workdir.

Approvals are kept per version: `omac register --force` adds the new one and
keeps the older ones. `omac deregister` removes only the approval of the
version registered last, so earlier ones stay. Files that change
back to a version you approved before, for example after you switch branches,
match that approval again. `omac start` still refuses to launch, because the
files differ from what you registered last. With `--skip-unregistered` the
approved version runs and omac prints a warning. A running session that
reloads its skills also runs it.

### Skill instructions

The harness also reads each skill's `SKILL.md` itself and gives it to the model
as instructions. The agent can edit those files too, for example to plant
instructions that every later session would follow. So at every launch, omac
checks each omac skill in the workdir and in the user-global skill folders.
`omac serve --workdir` also checks the folder it names. An omac skill is a
skill folder with an `omac.yaml`, or one whose name you have approved before. Harnesses also load skills from folders
nested inside a skill folder, so omac checks those too: an approved
`.opencode/skills/slack` moved to `.opencode/skills/team/slack` and edited is
still hidden. omac hides the whole skill folder from the sandbox for that
session, and prints why, when:

- the skill's files do not match an approved version,
- its `omac.yaml` is missing or is not a regular file, or
- the skill contains a `SKILL.md` that the approval does not cover: a symlink
  named `SKILL.md`, a file under a folder the bundle hash skips (such as
  `build/` or `node_modules/`), or anything behind a symlinked folder that
  leads outside the skill. Symlinked folders that stay inside the skill, like
  a Python venv's `lib64 -> lib`, are fine.

If omac cannot list one of the skill folders (for example because it was
replaced by a file), or it holds more than 50,000 folders, omac hides that
whole folder and keeps checking the others.

For example, if an agent appends text to `.opencode/skills/slack/SKILL.md`,
`omac start` refuses to launch; `omac start --skip-unregistered` instead
prints `skill "slack": its files do not match an approved version, so its
SKILL.md instructions are untrusted ...` and hides the skill when using the
built-in sandbox.
Review the change, then run `omac register slack --force`.

This has limits:

- The check runs at launch. An edit made during a session is visible to that
  session and, under `omac serve`, to every session until serve restarts.
- Plain skills (a `SKILL.md` without an `omac.yaml`) have no approval, so omac
  cannot check them. They carry no integrity guarantee: like `AGENTS.md` or
  any other file in your project, the agent can change them. Review changes to
  them as you would review code.
- Hiding needs omac's native sandbox. With a non-native sandbox profile, omac
  only prints a warning.

When upgrading omac on a machine with existing registered skills, only
**user-global** skills (registered outside any workdir) are automatically
approved for the first run, and only when the skill's on-disk content still
matches the bundle hash recorded at registration. The recorded hash is the
only evidence of what you reviewed when you registered the skill, so it is
what the upgrade trusts. A user-global skill whose content has changed since
registration is not migrated: review the change on the host and re-register
the skill with `omac register --force`. Workdir-local skills — which the agent
can write — always require an explicit `omac register` from a host terminal.

If you change an approved skill yourself, omac refuses to run it until you
review the change and re-register it with `omac register --force`.

## Launcher config trust

The launcher config (`oh-my-agentic-coder.yaml`) controls which sandbox command omac runs on your machine. That command executes before any confinement exists, with your full user environment, so it must not be under the project's control.

omac enforces this: security-sensitive launcher fields (`sandbox.*`, `audit.*`, `facade.base_env_passthrough`) are accepted only from your user-global config (`~/.config/omac/config.yaml`) or omac's compiled-in defaults. A project-local `<workdir>/.opencode/oh-my-agentic-coder.yaml` can only contribute operational settings (cache scope, facade timeouts). Opening a repository cannot change the sandbox runtime, disable the audit trail, or redirect audit logs.

Sandbox policy grants (filesystem paths, network hosts, environment variables) live in the sandbox profile (`~/.config/omac/sandbox-profiles/default.json`), which has no project-local equivalent. Profile paths referenced in launcher templates are likewise restricted to that directory.

## Environment filtering

The sandbox does not inherit all environment variables from the shell that
launched omac. It starts from an explicit allow list — the `OMAC_*` prefix,
basic system variables (`HOME`, `PATH`, `LANG`, …), and the key the selected
harness needs to call its AI provider — and strips everything else, including
any ambient cloud tokens, before the agent starts.

**Known limitation — the harness's AI provider credentials are reachable
inside the sandbox.** This is unavoidable, since the harness needs them to
function. For harnesses like claude-code, the key arrives as an environment
variable (`ANTHROPIC_API_KEY`). For harnesses like opencode, credentials are
stored in OpenCode's data folder (`~/.local/share/opencode` by default, the
workdir's own data folder with `--data-scope workdir`), which is mounted inside
the sandbox. Either way, a sufficiently capable agent could read
them. Skill secrets are fully isolated; harness credentials are not.
