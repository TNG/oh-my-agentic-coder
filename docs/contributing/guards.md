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
| A command that prints the folder of a registered skill strips the characters that change what a terminal shows. The project's registry is writable by the agent, and only its skill names are validated. | `TestRegisteredSkillDirIsStrippedBeforePrinting` in `internal/cli/display_sanitization_security_test.go` runs each such command on folders with every unsafe character. A new command that prints the folder has to be added to that test. |
| Every folder where omac keeps its configuration, its logs or the data of all workdirs is in the protected baseline, so that a broad grant does not open it to the agent. | `TestOmacFoldersAreProtected` in `internal/sandboxprofile/omac_folders_test.go` takes each folder from the function that decides it, with the XDG variables unset and set, and checks it against the baseline of the platform the test runs on. `TestSecurityConfigDirIsProtected`, `TestSecurityStateDirIsProtected` and `TestSecurityDataDirIsProtected` in `profile_ref_security_test.go` check the entries of both baselines. A new kind of folder fails nothing until it is added to the list in `TestOmacFoldersAreProtected`. |
