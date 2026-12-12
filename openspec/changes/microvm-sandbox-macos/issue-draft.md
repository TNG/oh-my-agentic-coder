<!--
Draft for the GitHub "Feature or task" form. Post it, then delete this file.
Title: Agents cannot use Docker, daemons or root inside the omac sandbox
-->

### Summary

Agents in an omac session cannot run Docker, Testcontainers, the Gradle daemon
or anything that needs root, because the sandbox runs them as a restricted
process on the host. This blocks integration tests and builds for many
projects.

### Current situation

omac runs the harness under Seatbelt (macOS) or bubblewrap and Landlock
(Linux). That can only take access away. The host's Docker daemon is not
exposed because access to it is effectively root on the host. Gradle's daemon
needs a random loopback port, and on macOS the only workaround,
`open_port: [0]`, opens every loopback port on the host. Root, kernel features
and Linux-only tooling are not available at all.

ADR 0002 points to a VM skill for builds, which runs single commands elsewhere
and copies files back and forth. That does not let the agent itself work in an
environment where these tools are available.

### Expected outcome

An agent session in which the agent can use Docker, daemons, any port and root
for its own work, while host files, network access and skills stay controlled
by the user's sandbox profile as they are today.

### Impact

Projects with container-based integration tests or Gradle builds cannot be
worked on end to end in omac. Users either disable the sandbox or open broad
grants such as `open_port: [0]`.

### Evidence (optional)

- ADR 0002 (`docs/adr/0002-vm-execution-outside-core.md`), Context section
- Spec and spike: `openspec/changes/microvm-sandbox-macos/`; a spike ran
  git, npm, Docker, SSH and OpenCode in such a VM on macOS (results in the
  design's "Spike results")

### Suggested fix (optional)

A built-in `microvm` sandbox runtime on macOS that runs the harness in a
per-session Linux microVM with no network device; host files served by a
confined 9P server, network only through omac's proxy over vsock. Needs ADR
0003 (`docs/adr/0003-microvm-sandbox-backend.md`). Reviewed by: <name>.
