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
| Every OpenCode Desktop data folder that omac writes server passwords into is a protected path of the sandbox baseline. A new Desktop version brings new folders; add their app IDs and layouts to `internal/opencodestate`, and the test then requires them in the baseline. | `TestDesktopDataDirsAreProtected` in `internal/opencodestate/desktop_test.go` |
| A command that prints the folder of a registered skill strips the characters that change what a terminal shows. The project's registry is writable by the agent, and only its skill names are validated. | `TestRegisteredSkillDirIsStrippedBeforePrinting` in `internal/cli/display_sanitization_security_test.go` runs each such command on folders with every unsafe character. A new command that prints the folder has to be added to that test. |
