# Design: silent detections in the session scratch directory

## Decision

`startProtectedWatch` receives the scratch directories the launcher created
for this session: the temp directory and, on macOS, the cache directory
(#616). The watch stores them and skips only the *reporting* for paths below
them: `observe` still adds the path to the facade's protected set and emits
the audit event, then returns it as "no notice needed".

```
launcher: scratch = {Temp: …/omac-sandbox-tmp-<n>, Cache: … on macOS}
          → scratch.Temp is TMPDIR in the sandbox env
          → --private-tmp/--private-cache grant
          → startProtectedWatch(..., scratch)
          → scratchRoots = canonical form of each, stored once

watch tick: path = scratch.Temp/<clone>/.env
            checker.Add(path)                     (unchanged, raw path)
            audit "protected-file-watch"          (unchanged, raw path)
            canonical = pathutil.Canonical(path)
            pathutil.UnderCanonical(one of scratchRoots, canonical) → skip list, no dialog
```

A path outside the directory takes the unchanged route: prefs check,
decision dialog, session-end report.

## Security argument

The warning exists because the launch-time mask cannot cover a file that
appears later, so the agent may read something it should not. In these
directories that concern does not apply:

- omac creates them with a random name that only the sandboxed process
  receives, as `TMPDIR` and on macOS as `DIRHELPER_USER_DIR_SUFFIX`.
- They are deleted when the session ends.
- A protected file there is one the session wrote, because no other
  program normally knows the name.

One process class can reach them anyway: a process of the same user that
runs outside a sandbox and knows the path. Another sandbox cannot: a session
reaches only its own scratch directories, on Linux and, since #616, on macOS.
Such a process can only write content it already has, so the warning would
not have prevented a read. `docs/security.md` states this gap.

The audit trail does not lose anything, because the emission happens
before the skip. `GET /sandbox/denied` stays honest for the same reason.

`omac serve` creates the scratch directories once for the whole serve
process and shares them across the inner sessions it starts, so the
exemption covers all of them.

## Rejected alternatives

- **Remove the directories from the watch roots.** Cheaper (no walk), but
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

A path is exempt when the file and the folder that holds it are both below
the same one of `scratchRoots`, which are resolved once when the watch
starts: `pathutil.UnderCanonical(root, pathutil.Canonical(path))` and the same
for `filepath.Dir(path)`. The separator boundary keeps a sibling whose name
only shares a prefix (`omac-sandbox-tmp-1` versus `omac-sandbox-tmp-10`) out.
Checking both sides closes the two link directions: a link inside a scratch
directory that points outside it still warns, and so does a `.env` link in
the project that points into one. Otherwise an agent could place a `.env` in
the project without a warning, and anything later written into that file
would land in a folder the agent can read.

Re-resolving the roots on every tick would let a process with write access
to a parent replace a directory with a symlink to a broader tree and silence
warnings there, so the roots are pinned at launch.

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
