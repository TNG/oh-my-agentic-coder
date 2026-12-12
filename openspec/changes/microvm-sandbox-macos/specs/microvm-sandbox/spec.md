# microvm-sandbox

## ADDED Requirements

### Requirement: Selecting the microVM runtime
omac SHALL offer a sandbox runtime named `microvm`, selectable only through the global launcher config (`sandbox.default_profile: microvm`). A project-local launcher config SHALL NOT be able to select or configure it. `omac start` and `omac serve` SHALL use it without new flags. On a host that is not macOS, selecting `microvm` SHALL fail before any process starts, with an error that names the platform and the supported alternative (`builtin`).

#### Scenario: Opt-in on macOS
- **WHEN** `~/.config/omac/config.yaml` sets `sandbox.default_profile: microvm` and the user runs `omac start opencode` on macOS 13 or later
- **THEN** the harness runs inside a Linux VM and not as a host process under Seatbelt

#### Scenario: Project file cannot switch runtime
- **WHEN** `<project>/.opencode/oh-my-agentic-coder.yaml` sets `sandbox.default_profile: microvm` and the global config does not
- **THEN** omac uses the global runtime and does not boot a VM

#### Scenario: Linux host
- **WHEN** `sandbox.default_profile: microvm` is set on Linux and the user runs `omac start`
- **THEN** omac exits with an error stating that `microvm` is supported on macOS only

### Requirement: Verified guest image
omac SHALL boot only a guest image whose SHA-256 equals the hash compiled into the running omac binary for the host architecture. A missing image SHALL be downloaded and verified before boot. A hash mismatch SHALL stop the launch, delete nothing outside the image cache, and name the expected and actual hash.

#### Scenario: Tampered image
- **WHEN** the cached image file is modified after download
- **THEN** the next launch refuses to boot and reports the hash mismatch

### Requirement: One disposable VM per session
Each session SHALL boot its own VM. The VM's root disk SHALL be a session-private copy-on-write clone of the image and SHALL be deleted when the session ends, including after SIGINT, SIGTERM or a crash detected at the next launch. Two sessions SHALL NOT share a VM or a writable root disk.

#### Scenario: Changes outside shares do not persist
- **WHEN** the agent runs `sudo touch /etc/marker` in one session, and a new session is started afterwards
- **THEN** `/etc/marker` does not exist in the new session

#### Scenario: Parallel sessions
- **WHEN** two `omac start` sessions run at the same time
- **THEN** two separate VMs run, and stopping one leaves the other running

### Requirement: Full access inside the guest
Inside the VM the harness SHALL run as a user whose uid and gid equal the host user's, with passwordless `sudo` and membership in the `docker` group. A Docker engine SHALL be available. omac SHALL NOT apply Seatbelt, Landlock, seccomp or port restrictions inside the guest.

#### Scenario: Testcontainers
- **WHEN** the agent runs a test suite that starts a `postgres` container via Testcontainers and the user allows `registry-1.docker.io` in the prompt
- **THEN** the image is pulled through omac's proxy, the container starts inside the VM, and the tests can connect to it

#### Scenario: Any loopback port in the guest
- **WHEN** the agent starts a Gradle build whose daemon listens on a random loopback port
- **THEN** the build succeeds without any `open_port` entry in the profile

### Requirement: Host files through the filtering file server
Every filesystem grant of the effective sandbox profile and launcher flags SHALL be served to the guest by omac's file server and mounted in the guest at the same absolute path, with the grant's access level (read, write, read-write; folder or single file). The VM SHALL NOT have virtio-fs or any other direct share of host files. The file server SHALL run under the Seatbelt profile that the `builtin` runtime would generate for the same profile and flags, and SHALL additionally refuse any request for a path outside its grants or matching a protected path, `filesystem.deny` entry or protected name, unless lifted by `filesystem.override_deny`. The file server SHALL NOT follow symlinks on the host; symlinks SHALL be returned to the guest unresolved. A denied request SHALL fail with `EACCES` and be recorded in the audit trail.

#### Scenario: Workdir at the same path
- **WHEN** omac is started in `/Users/me/src/app`
- **THEN** the guest sees the project at `/Users/me/src/app`, and a file the agent writes there appears on the host owned by the host user

#### Scenario: Read-only grant
- **WHEN** the profile lists `~/Files/docs` under `filesystem.read`
- **THEN** the agent can read files there and every write fails

#### Scenario: Protected file inside the project
- **WHEN** the workdir contains `.env` and the profile does not list it in `override_deny`
- **THEN** the VM boots, and reading or overwriting `<workdir>/.env` from the guest fails with `EACCES`, even as root in the guest

#### Scenario: Protected file created on the host during the session
- **WHEN** the user creates `<workdir>/deploy.key` on the host while the session runs
- **THEN** the agent cannot read it

#### Scenario: Override
- **WHEN** `.env` is listed in `override_deny`
- **THEN** the agent can read `<workdir>/.env`

#### Scenario: Symlink out of a grant
- **WHEN** the workdir contains a symlink `keys -> /Users/me/.ssh`
- **THEN** reading `keys/id_ed25519` in the guest fails, and the file server never opens `/Users/me/.ssh`

#### Scenario: Same answer as builtin
- **WHEN** the same profile and workdir are used once with `builtin` and once with `microvm`
- **THEN** every path under the grants that is readable or writable in one runtime is readable or writable in the other

### Requirement: No network device; proxy is the only way out
The VM SHALL be configured without a network device. The only outbound path SHALL be omac's filtering proxy on the host, reached over vsock. Domain filtering, hard-denied metadata hosts, the approval prompt, learned decisions and network audit events SHALL behave as for the `builtin` runtime. `network.mode: blocked` SHALL expose no proxy to the guest. `network.enforcement: env-only` SHALL be a launch error naming the field.

#### Scenario: Root cannot add a route
- **WHEN** the agent, as root in the guest, tries to bring up a network interface or send a UDP DNS query to `1.1.1.1`
- **THEN** no interface besides loopback exists and the query gets no answer

#### Scenario: Prompt as usual
- **WHEN** the agent runs `curl https://example.org` for the first time in a session with prompting enabled
- **THEN** the user sees omac's usual approval dialog for `example.org` and the request proceeds only if allowed

### Requirement: allow_tcp_connect through proxy tunnels
For a microVM session, the proxy SHALL accept `CONNECT <host>:<port>` when `<port>` is listed in `network.allow_tcp_connect`, for any host and without a prompt, matching the `builtin` meaning of the field. Metadata hosts and link-local addresses SHALL stay denied. `CONNECT` to a port that is neither HTTP(S) nor listed SHALL be refused. Each tunnel SHALL be recorded in the audit trail with host and port. The guest SHALL provide `omac guest connect <host> <port>` and an SSH client config whose `ProxyCommand` uses it for all hosts. No SSH key or agent SHALL be forwarded from the host.

#### Scenario: git over SSH
- **WHEN** the profile has `allow_tcp_connect: [22]` and the agent runs `git clone git@github.com:org/repo.git` with a key it can read
- **THEN** the connection goes through the host proxy, succeeds, and the audit trail records `github.com:22`

#### Scenario: Port not granted
- **WHEN** `allow_tcp_connect` is empty and the agent runs `ssh example.org`
- **THEN** the proxy refuses the tunnel and the command fails

#### Scenario: Host SSH keys stay protected
- **WHEN** the agent tries to read `~/.ssh/id_ed25519` and the profile has no `override_deny` for it
- **THEN** the read fails, as under `builtin`

### Requirement: Host-controlled forwarding
Every host↔guest connection SHALL use vsock. For each vsock port, the host SHALL connect only to the single host target configured for it by omac; the guest SHALL NOT be able to choose a host address or port. Guest-to-host forwards SHALL exist only for the runner's control and terminal channels, the file server, the proxy, the facade and each `open_port` entry. The proxy is the only service that receives a guest-chosen destination, and it filters it. Host-to-guest forwards SHALL exist only for each `listen_port` entry and the harness serve port, and SHALL listen on host loopback only. A connection on any other vsock port SHALL be refused and recorded in the audit trail.

#### Scenario: Unlisted host port
- **WHEN** a host service listens on `127.0.0.1:5432` and `5432` is not in `open_port`
- **THEN** no connection from the guest reaches it

#### Scenario: Dev server visible on the host
- **WHEN** `listen_port` contains `3000` and the agent starts a server on guest port 3000
- **THEN** `http://127.0.0.1:3000` on the host reaches it, and the port is not reachable from other machines

### Requirement: Skills through the facade
`$OMAC_BASE`, `$OMAC_<NAME>_BASE`, `$OMAC_SOCKET` and `$OMAC_FACADE_TOKEN` SHALL work in the guest with the same values as for `builtin`, forwarded to the host facade. Facade token checks, approvals and audit SHALL be unchanged. `GET $OMAC_BASE/sandbox/denied` SHALL report paths outside the shares as not shared into the VM.

#### Scenario: Calling a skill
- **WHEN** the agent sends a request with the facade token to `$OMAC_SKILL_MARKETPLACE_BASE/...`
- **THEN** the request reaches the sidecar on the host and the response returns to the agent

### Requirement: Harness, terminal and serve mode
The runtime SHALL support every harness omac supports (opencode, claude-code, codex, copilot, pi, codewhale). omac SHALL run a Linux build of the same harness version that is installed on the host, installing it into the persistent cache disk on first use through the proxy. A harness without a working Linux install recipe SHALL fail before boot with an error naming the harness. Login files a harness declares as guest-only SHALL be kept on the cache disk and SHALL NOT be written to the host config home; omac SHALL NOT copy host Keychain items into the guest. With `omac start`, terminal input, output and window resizes SHALL be relayed, and omac SHALL exit with the harness's exit code. With `omac serve`, the harness SHALL be reachable on the same host port as with `builtin`, so OpenCode Desktop connects without changes.

#### Scenario: Each harness starts
- **WHEN** `omac start <harness>` runs with the microVM runtime for each supported harness
- **THEN** the harness starts inside the VM at the host's version

#### Scenario: Login stays in the VM
- **WHEN** the user logs in to Claude Code inside the VM
- **THEN** the login file is on the cache disk, `~/.claude` on the host has no new credentials file, and the next session with the same cache scope is logged in

#### Scenario: Exit code
- **WHEN** the harness exits with code 3
- **THEN** `omac start` exits with code 3 and the VM is stopped

#### Scenario: OpenCode Desktop
- **WHEN** `omac serve --for-opencode-desktop` runs with the microVM runtime
- **THEN** OpenCode Desktop lists the server and can open a session in the project

### Requirement: Diagnostics
`omac doctor` SHALL, when `microvm` is selected, report: macOS version, host architecture, presence and version of the hypervisor helper, image cache state and hash, whether the selected harness has a Linux install recipe, and every profile field that would block a launch.

#### Scenario: Helper missing
- **WHEN** `vfkit` is not installed and `microvm` is selected
- **THEN** `omac doctor` reports it as a failure with the install command, and `omac start` fails with the same message before booting
