# Design: silent detections in the session scratch directory

## Decision

`startProtectedWatch` receives the scratch directory the launcher created
for this session. The watch stores it and skips only the *reporting* for
paths below it: `observe` still adds the path to the facade's protected
set and emits the audit event, then returns it as "no notice needed".

```
launcher: sandboxTmp = os.MkdirTemp("", "omac-sandbox-tmp-")
          → TMPDIR in the sandbox env
          → --read/--write grant (already the case)
          → startProtectedWatch(..., sessionScratch: sandboxTmp)
          → scratchRoot = pathutil.Canonical(sandboxTmp), stored once

watch tick: path = sandboxTmp/<clone>/.env
            checker.Add(path)                     (unchanged, raw path)
            audit "protected-file-watch"          (unchanged, raw path)
            canonical = pathutil.Canonical(path)
            pathutil.UnderCanonical(scratchRoot, canonical) → skip list, no dialog
```

A path outside the directory takes the unchanged route: prefs check,
decision dialog, session-end report.

## Security argument

The warning exists because the launch-time mask cannot cover a file that
appears later, so the agent may read something it should not. In this
directory that concern does not apply:

- omac creates it with `os.MkdirTemp`, so the name is random and only the
  sandboxed process receives it, as `TMPDIR`.
- It is deleted when the session ends.
- A protected file there is one the session wrote, because no other
  program normally knows the name.

One process class can reach it anyway: another process of the same user
that knows the path. On macOS every sandbox can list and write under
`/var/folders`, the directory's parent, because the platform baseline
grants that write; on Linux a sibling sandbox sees only its own scratch
bind. Such a process can only write content it already has, so the warning
would not have prevented a read. Closing that gap means narrowing the
macOS baseline write grant, which is a separate change with its own
breakage risk. This change does not pretend the grant is absent;
`docs/security.md` states it.

The audit trail does not lose anything, because the emission happens
before the skip. `GET /sandbox/denied` stays honest for the same reason.

`omac serve` creates one directory for the whole serve process and shares
it across the inner sessions it starts, so the exemption covers all of
them.

## Rejected alternatives

- **Remove the directory from the watch roots.** Cheaper (no walk), but
  the audit events and the facade entries disappear with it. The watch is
  the record of what the agent could read; a silent gap is worse than a
  silent notice.
- **A prefs exception for the `TMPDIR` parent.** It would silence `.env`
  files that other programs (editors, build tools, a user shell) create in
  the shared temporary folder, which can hold real secrets. It also needs
  a new storage shape, and the exact folder is not stable across macOS
  versions.
- **A pattern such as `omac-sandbox-tmp-*`.** A pattern language in the
  prefs file was rejected for the earlier exception work, and it would
  cover paths omac did not create.
- **Suppress only after the first dialog per session.** Still one dialog
  per session and an extra prefs/persistence path for no gain.

## Matching rule

A path is exempt when both the file and the folder that holds it are below
`scratchRoot`, which is resolved once when the watch starts:
`pathutil.UnderCanonical(scratchRoot, pathutil.Canonical(path))` and the same
for `filepath.Dir(path)`. The separator boundary keeps a sibling whose name
only shares a prefix (`omac-sandbox-tmp-1` versus `omac-sandbox-tmp-10`) out.
Checking both sides closes the two link directions: a link inside the
directory that points outside it still warns, and so does a `.env` link in
the project that points into it. Otherwise an agent could place a `.env` in
the project without a warning, and anything later written into that file
would land in a folder the agent can read.

Re-resolving the root on every tick would let a process with write access
to the parent replace the directory with a symlink to a broader tree and
silence warnings there, so the root is pinned at launch.

`startProtectedWatch` refuses a native launch without a scratch directory,
so a call site cannot lose the exemption by dropping the argument.
`observe` still treats an empty value as "no exemption" for direct
callers and unit tests.

## Tests

- A detected path below the scratch directory: no fresh path returned, one
  audit event, entry in the protected set.
- Detected paths outside it, including a prefix sibling: reported as
  before.
- A symlink inside the directory that points outside it: reported.
- Replacing the directory with a symlink to a broader tree: reported,
  because the root is pinned at launch.
- `startProtectedWatch` stores the directory it receives.
