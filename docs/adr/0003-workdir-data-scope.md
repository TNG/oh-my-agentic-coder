---
title: "ADR 0003: Give each working directory its own XDG data directory by default"
description: Keep agents in different working directories from resuming each other's tasks or sharing stored project data through the same application directory.
---

Status: proposed for [#623](https://github.com/TNG/oh-my-agentic-coder/issues/623).

## Context

During a review, an agent wrote a file, failed to edit it with `EPERM` (operation not permitted), then edited it successfully. In between, someone had started a second agent in a different worktree. The first agent was still running.

The two sandboxes had different write permissions throughout. Each had its own OpenCode service and port, but both services opened the same session database. OpenCode marks work for recovery while it is running. On startup, a managed service checks those markers against the tasks running in its own process. It can mistake another service's active task for interrupted work.

The second service then works in the first session's directory with the second sandbox's permissions. This can happen even when the second agent was only meant to do research. In a controlled test, a parent agent received a result while its original subagent was still waiting for a model response. With separate databases the second service left the task alone.

The same shared directory also holds logs, snapshots and shell output. A sandbox that cannot read a client's checkout directly may still be able to read a copy of its code there. Separating the databases alone would fix the observed recovery problem but leave those copies accessible.

## Proposed decision

Use the working directory (`workdir`) as the default boundary for persistent application data in the built-in sandbox. Set `XDG_DATA_HOME`, the standard location for that data, for every agent and the programs it starts.

For example, two worktrees of one repository get different data directories. Reopening either worktree from a terminal or OpenCode Desktop finds its previous chats. A branch switch in the same directory keeps the same data. The rule also works outside Git.

### Choosing the scope

The user's `config.yaml` can set the default. `--data-scope` overrides it for one invocation.

```yaml
data:
  scope: workdir
```

| Scope | Data the agent uses |
|---|---|
| `workdir` (default) | A persistent directory outside the checkout, keyed by the canonical path of the working directory. |
| `global` | The user's existing host data directory, including any existing OpenCode history. This restores the original sharing and recovery risks. |

Only the host user can opt into sharing. A cloned repository must not be able to select `global` for itself. Switching scopes does not copy or merge data. Cache settings and cache cleanup are independent: users can share downloaded packages without sharing chats.

### Applying the boundary

- Grant the sandbox access to its own data directory. Replace the automatic grants for the host's OpenCode and OpenTUI data directories. Setting a variable alone would leave the old files accessible. A conflicting path override such as `OPENCODE_DB` must not silently reconnect a workdir to the shared database.
- Use the same scope for `start`, `continue`, `resume` and `serve --for-opencode-desktop`. An empty local history stays empty. Looking up sessions must not start a host service against the sandbox's data or fall back to global history.
- Keep classic multi-directory `serve` on its existing shared storage. A server picks its database at startup and cannot switch it as the user changes projects. External launchers keep their existing behavior by default. Reject explicit requests for `workdir` where omac cannot enforce it.

## Alternatives considered

| Alternative | Why not choose it as the default? |
|---|---|
| Widen write permissions or warn about parallel runs | Neither prevents duplicate work. Wider permissions let the wrong process change the first project's files. |
| Separate services, ports or `--standalone` alone | A later managed service can still pick up work recorded in the shared database. |
| Set only `OPENCODE_DB` | This has fewer effects on other tools, but leaves snapshots, logs and shell output shared. |
| Share data per repository, configuration or profile | Two worktrees of one repository or two projects for the same client can still interfere. |
| Give each launch its own database | Temporary storage loses history. Persistent per-launch databases split the session list and require routing each resume to the right database. |
| Allow only one service per workdir | A lock blocks intentional parallel work. Reusing a service requires checking that permissions, credentials and lifetimes match. |
| Wait for OpenCode to track task ownership across processes | That would also help within one workdir, but would leave stored project data shared across workdirs. |

## Consequences

**Agents in the same workdir still share data.** Parallel starts remain possible without a lock or a startup warning. Recovery can still interfere within that directory. Different agents and their tools share its XDG data directory, even if they have different permissions.

**Existing chats remain on the host.** The first isolated start has a fresh history. A login stored only in the old database may require signing in again. Do not copy tokens or a live database automatically. Deleting a worktree keeps its data; reusing the same path brings that history back.

**Tools may start with empty state.** Programs that honor `XDG_DATA_HOME` will see the workdir's data. Claude Code, Codex and Copilot keep their own session stores elsewhere. This change does not isolate those stores or move their logins.

[Redirected directory grants (#532)](https://github.com/TNG/oh-my-agentic-coder/issues/532) concern which paths the sandbox can access. [Working-context profiles (#587)](https://github.com/TNG/oh-my-agentic-coder/issues/587) could later supply identities and credentials across several workdirs without requiring them to share a session database.
