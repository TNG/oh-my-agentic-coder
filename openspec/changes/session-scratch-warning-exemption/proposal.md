# No mid-session warnings for the session's own scratch directory

## Why

Agents clone repositories and set up test environments in their temporary
folder. Under omac that folder is the per-session scratch directory that
`omac start` and `omac serve` create (`$TMPDIR/omac-sandbox-tmp-<n>`) and
export to the harness as `TMPDIR`. The launcher passes it as an explicit
read/write grant, so the deny scan walks it, and the mid-session watch
reports every `.env` a clone or a test setup creates there.

The existing exceptions cannot remove that noise:

- An exact-path exception names today's path. The next launch creates a
  different random directory, so the dialog returns every session.
- The folder choices come from the launch path and stop before `$HOME`.
  The scratch directory is offered only if the session was started inside
  it, which never happens in practice.

The result is a dialog the user can answer without changing anything, on
every session that runs a test setup.

## What Changes

- The mid-session watch keeps scanning the scratch directory and keeps
  adding each detection to the facade's protected set and to the audit
  log, but it does not report paths below it: no decision dialog, no
  fallback popup, no session-end line.
- The launcher passes the directory it created to the watch
  (`startProtectedWatch`). There is no new configuration key and no new
  prefs entry.
- Everything outside the scratch directory keeps its warnings.

## Why the exemption is safe

The directory is created for this launch with a random name, exported as
`TMPDIR` into the sandbox, and removed when the session ends. No other
program normally knows the name, so a protected file in it is one this
session wrote.

A same-user process can reach the directory when it knows the path. On
macOS another sandbox can list and write under `/var/folders`, the
directory's parent, because the platform baseline grants that write. Such
a process can only write content it already has, so the warning would not
have prevented a read. The exemption drops a notice that cannot protect a
secret, not a protection.

The record stays complete: the audit log still gets one
`protected-file-watch` event per path, and `GET /sandbox/denied` still
answers for it.

## Scope

In scope:

- The scratch directory of the current launch, on every platform.
- `omac start` and `omac serve`, which both create and export it.

Out of scope:

- Files outside that directory, including a repository the agent clones
  into a granted folder other than the scratch directory.
- Making the exemption configurable. It follows from who created the
  directory, not from a user choice.
