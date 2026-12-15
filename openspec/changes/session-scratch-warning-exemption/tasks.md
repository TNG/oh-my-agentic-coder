# Tasks: session-scratch-warning-exemption

One pull request, `fix(cli): stop warning about protected files in the session scratch directory`.

## 1. Watch exemption (`internal/cli/protected_watch.go`)

- [x] 1.1 Add the session scratch directory to `protectedWatch` and to the
      `startProtectedWatch` parameters; document why it is not a notice source.
- [x] 1.2 In `observe`, keep the protected-set entry and the audit event, and
      skip the path when the matching rule in `design.md` holds.
- [x] 1.3 An empty scratch path keeps the previous behavior.
- [x] 1.4 Refuse a native launch that passes no scratch directory, so a call
      site cannot lose the exemption by dropping the argument.
- [x] 1.5 Resolve the scratch directory once at launch and compare lexically,
      so replacing it with a symlink cannot widen the exemption.

## 2. Call sites

- [x] 2.1 `internal/cli/start.go`: pass the `sandboxTmp` created for the launch.
- [x] 2.2 `internal/cli/serve.go`: pass the `sandboxTmp` created for the session.

## 3. Tests (`internal/cli`)

- [x] 3.1 A path below the scratch directory is not returned as fresh, but is
      audited and present in the protected set.
- [x] 3.2 Paths outside it warn as before, including a directory whose name
      only shares the `omac-sandbox-tmp-` prefix.
- [x] 3.3 `startProtectedWatch` carries the directory into the watch.
- [x] 3.4 Direct callers of `observe` keep the old behavior with an empty
      scratch path.
- [x] 3.5 Assert the audit action and path and the `mid-session` rule, not just
      the event count.
- [x] 3.6 A symlink inside the directory that points outside it still warns.
- [x] 3.7 Walk `handle` and `report`: no dialog, no popup, no session-end line.
- [x] 3.8 A native launch without a scratch directory is refused.
- [x] 3.9 Replacing the directory with a symlink to a broader tree does not
      silence warnings there.
- [x] 3.10 A protected-pattern symlink outside the directory that points into
      it still warns.

## 4. Docs

- [x] 4.1 `docs/security.md`: state that the per-launch scratch directory is
      scanned and audited but not reported, and why.
- [x] 4.2 Check the `$TMPDIR` row of the grant table for consistency.
- [x] 4.3 State the macOS cross-session write access and the `serve` scope in
      `docs/security.md`, the proposal and the design.
