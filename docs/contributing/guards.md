---
title: Guards against recurring mistakes
description: Which kind of automated check to add when a mistake shows up again.
---

Rules for mistakes that keep coming back. The checks are the source of
truth; a row only says which kind of check to add when the same mistake
shows up in a new place.

- Add a row only for a mistake that has happened before, and only together
  with a check that fails on it.
- Delete a row once the mistake can no longer happen.

| Rule | Enforced by |
| --- | --- |
| A sandbox session that hides omac's config folder refuses commands by default; commands opt in only for invocations that can run there. | `TestSessionSafeCommands`, `TestSandboxAllowedInSession`, and `TestRunRefusesCommandsInASessionThatHidesConfig` in `internal/cli/session_guard_test.go` |
| When docs repeat a path, flag or command that the code decides, a test reads the doc page and fails when the two differ. | Go tests that open a page under `docs/` and compare it with the values from the code: `grep -rln '\.\./\.\./docs/' --include='*_test.go' internal` |
