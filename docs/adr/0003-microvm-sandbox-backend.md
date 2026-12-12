---
title: "ADR 0003: A microVM as a sandbox backend in omac's core"
description: Allow a built-in sandbox runtime that runs the harness inside a Linux microVM, as an exception to ADR 0002.
---

Status: proposed, not yet discussed in the architecture meeting. Design and spike: [`openspec/changes/microvm-sandbox-macos`](../../openspec/changes/microvm-sandbox-macos/proposal.md).

## Context

[ADR 0002](./0002-vm-execution-outside-core.md) keeps VM-based execution out of omac's core: no VM lifecycle, no `--vm` flag, no `omac vm` command. Its question was where *builds* run when the agent stays in the Seatbelt or bubblewrap sandbox and needs Docker, a daemon or another OS. Its answer was a skill.

A different need has come up: running the agent itself in a VM. Inside a microVM (a small Linux VM that boots in a second or two) the agent can be root, run `dockerd`, open any port and install packages, because none of that touches the host. The VM boundary replaces Seatbelt as the isolation boundary. omac still decides what crosses it: which host files, which network hosts, which host ports, which skills.

A skill cannot provide this. A skill is something the sandboxed agent calls; here the question is what the sandbox is.

## Options

**A. Do nothing.** Agents that need Docker or root keep using a VM skill per ADR 0002, one command at a time, with files copied back and forth.

**B. A separate binary plugged in through the launcher template.** An `omac-microvm` binary is configured as a custom sandbox runtime. The core stays free of VM code, but the binary must re-implement or import the proxy, approval prompt, profile parsing and audit, and stay compatible with every flag the launcher passes.

**C. A built-in runtime `microvm` (proposed).** Next to `builtin` and `nono`, selected the same way (`sandbox.default_profile`). It reuses the supervisor, profile, protected-path set, Seatbelt profile generator, proxy, prompt, facade and audit trail as they are.

## Decision (proposed)

Option C, as a narrow exception to ADR 0002:

- The exception covers one thing: running the harness inside a VM as its sandbox. ADR 0002 still applies to running builds or commands on other machines. No `--vm` flag, no `omac vm` command, no target files.
- The facade stays the only way for the agent to act outside its sandbox. The VM gets no network device; its only channel to the host is vsock, and the host decides what each vsock port connects to.
- ADR 0002's security requirements for VM skills apply to this runtime: no host mounts beyond the profile's grants, no Docker socket or credentials from the host, network limits enforced outside the guest, one VM per session.
- Host files reach the guest only through omac's own file server, which runs under the same Seatbelt profile the `builtin` runtime would apply. The runtime must never be weaker than `builtin` for host files.
- macOS first. Linux hosts may follow with another hypervisor in a later decision.

## Evidence

A spike (`scripts/microvm-spike/`, results in the design's "Spike results")
ran git, npm, Docker and SSH in such a VM on an Apple M5 Pro: protected
files stayed hidden in the guest, the guest had no route out except the
proxy, and the work completed. It also found what the runtime costs and
needs: small-file work in the shared folder is 6 to 20 times slower than
on the Mac, every host service must use one multiplexed vsock connection
(Apple's Virtualization service crashed otherwise), and omac has to build
its own guest kernel. OpenCode 2.4.1 also ran in the VM, used from the
Mac's terminal UI; a real agent task was blocked only by model access,
because the default provider's login lives in a plugin's own folders on
the Mac.

## For the meeting

Besides accepting or rejecting this record, the spike leaves these
decisions, each described in the design:

1. **Runner** (design D1): vfkit, an external signed binary that leaks vsock
   connections under load, or omac running the VM itself, which is faster
   but needs cgo and a code-signed omac.
2. **Shared-folder speed** (design Open Questions 2 and 3): `git status`
   takes 0.8 s instead of 0.05 s and `npm ci` 16 s instead of 2 s in the
   project folder. Accept it, keep dependency folders on the VM's disk
   (invisible to the editor on the Mac), or invest in a caching middle
   ground.
3. **Logins** (design D7): harnesses and their plugins keep logins in the
   macOS Keychain or in their own folders. Which of them the guest may
   receive, and how.
4. **Upkeep**: omac would build and publish its own Linux kernel and guest
   image and keep install recipes for six harnesses current.

## Consequences

- omac's core gains VM lifecycle code, a guest image to build and publish, a guest helper (a Linux build of omac) and a 9P file server. That is more code to maintain, which ADR 0002 wanted to avoid; the exception is limited to this runtime.
- `vfkit` becomes an optional host dependency for users who select the runtime.
- The default runtime stays `builtin`. Users who do not opt in see no change.
- New trusted code that parses guest input: the 9P server. It runs confined by Seatbelt and must be fuzzed.
