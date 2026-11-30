---
title: "ADR 0002: VM-based execution is kept as a sidecar feature, outside omac's core"
description: Keep VM lifecycle and remote execution in a skill sidecar instead of adding them to omac's core.
---

Status: accepted (architecture meeting, 2026-11-24). This supersedes the core-VM design in [#404](https://github.com/TNG/oh-my-agentic-coder/issues/404).

## Context

Agents run in an omac sandbox. Builds and tests fail there when their toolchain needs something the sandbox denies. Today that is:

- **Gradle builds and tests.** Gradle starts a daemon that talks to the client over a random loopback port. On Linux, Landlock cannot allow a port on localhost alone, so the grant would also allow outbound connections to that port on every other host. On macOS the workaround is `open_port: [0]`, which allows every port on loopback.
- **Testcontainers integration tests and `docker` commands.** They need a Docker daemon. The sandbox does not expose the host's, because access to that daemon is effectively root on the host: whoever controls it can mount any host directory into a container.

The same applies to any tool that needs a daemon, a kernel feature the sandbox denies, or a different operating system. Gradle and Testcontainers are the cases we have. Other stacks with the same needs follow the same decision.

This concerns projects that users run omac on, not omac's own build: omac's Go tests run inside the sandbox. The other case is testing omac itself, where sandbox behaviour on Linux and macOS needs a machine of that platform.

The question for the meeting was who owns such an environment: omac's core, or a skill. The full comparison is in [the architecture discussion](https://github.com/TNG/oh-my-agentic-coder/pull/417#issuecomment-7127703193).

## Options

**A. Build broker in the core ([PR #192](https://github.com/TNG/oh-my-agentic-coder/pull/192)).** omac handles the build itself: it resolves dependencies, injects registry credentials, proxies the Docker daemon and runs Gradle in a restricted executor.

**B. Managed VM in the core ([#404](https://github.com/TNG/oh-my-agentic-coder/issues/404), [PR #417](https://github.com/TNG/oh-my-agentic-coder/pull/417) onward).** omac creates and provisions a Lima VM, attaches sessions with `--vm`, copies worktrees and runs commands through `omac vm exec`.

**C. External VM, connection in the core.** The user brings the VM. omac owns target selection, the SSH key, the connection and the file transfer.

**D. Execution target as an ordinary skill (chosen).** A sidecar on the host holds the target's credentials and connects to the VM or provider. The agent calls it through the facade, like any other skill.

A and B add a second product to the core: provisioning, lifecycle, ports, images, keys and a command surface, for the tools and providers omac happens to support. That is an opinionated choice. It serves the users whose setup matches and nobody else, while the omac developers have to maintain that code for everyone. They also need a way for the agent to reach them. The facade is the only interface omac gives an agent for acting outside the sandbox, so a core build or VM path would have to invent a second one. Every new toolchain and provider would grow the core further.

C picks SSH as the single transport and puts connection handling and target credentials into the core, next to the same capability in skills. That is a second path with a second privilege model, and again only users who match that choice gain anything from it.

D reuses what every skill already gets: a host process outside the sandbox, secret injection, approval per route, a stable URL through the facade, and registration and removal per skill. A new provider or toolchain becomes a skill.

## Decision

VM-based execution stays a skill feature. omac's core gets no VM lifecycle, no `--vm` flag, no `omac vm` command, no target-file format and no build broker.

A skill that runs work elsewhere brings its own sidecar on the host. The sidecar selects and authorizes the target, holds its credentials, connects over SSH or a provider API, transfers files, runs commands, reports output and exit status, and cleans up. Users or providers create and manage the environment. A skill may also create it, within limits the user sets.

omac's core adds no logic for this. The agent sandbox, sidecar startup, secret injection, approvals and the facade are what omac already provides for any skill, and the skill interface does not change.

A VM skill is an ordinary skill. No flag, declaration or special case in the core marks it as a VM skill.

Provider and transport are not open questions. They are implementation details of the skill: Lima, microsandbox, a cloud sandbox, SSH, a provider API, or a mix of these. This record does not choose between them.

Do not add a second, direct path to external targets in the core.

### Planned proof of concept

One or two sidecar skills for external execution, chosen for what they are useful for: running a project's build and test commands on another machine, and testing omac itself on Linux and macOS. They double as a starting point for other providers and transports. Which providers and transports they cover is decided with the skills, not here. A follow-up issue will track the work.

## Security requirements for a VM skill

These are requirements for a skill that offers this, not properties of the sidecar runtime. A skill built for it must meet them; omac does not enforce them today.

- Keep target credentials and administration interfaces outside the sandbox and outside the guest. The sidecar must verify the target's identity and authorize each operation against the project's trusted configuration.
- Transfer only bytes the sandbox can read. A caller-supplied path must not become an unrestricted read or write on the host. Example: the agent asks to copy the worktree, not `/Users/me/.ssh`.
- Run repository code in the target. Never fall back to executing it on the host.
- Require the provider's isolation to hold against root in the guest: no host mounts, Docker sockets, forwarded credentials or host-execution bridges, and enforced network limits. A firewall inside the guest that root can switch off does not count.
- Define output, exit status, cancellation and cleanup. Verify isolation for each provider, runtime and operating-system combination. One VM shared by several sessions does not isolate them.

## Consequences

- The core stays as it is. PR #192 and the #404/#417 stack do not proceed as core features. Their reusable parts can move into a skill.
- A toolchain that needs a VM needs a skill. omac ships none, so until one is built there is no built-in answer.
- Isolation depends on the chosen provider. omac cannot promise VM-grade isolation for a target it did not create, so the skill has to state what it guarantees.
- A new provider or toolchain adds a skill. It does not reopen this decision.
