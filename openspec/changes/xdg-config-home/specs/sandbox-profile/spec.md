# sandbox-profile

<!--
Baseline: openspec/specs/ has no sandbox-profile spec yet. The requirement
below replaces the one of the same name in
openspec/changes/native-sandbox/specs/sandbox-profile/spec.md, so archive
native-sandbox before archiving this change.

Only the location changes: the fixed path `~/.config/omac` becomes "the config
folder" as defined in the capability `config-location`. Keep every other
sentence and scenario of the baseline requirement as it is.
-->

## MODIFIED Requirements

### Requirement: Profile resolution and first-start scaffolding
Sandbox profiles SHALL reside in `<config folder>/sandbox-profiles/`, one file per profile (`<name>.json`), where the config folder is `$XDG_CONFIG_HOME/omac` when `XDG_CONFIG_HOME` is set and `$HOME/.config/omac` otherwise (capability `config-location`). The rest of the baseline requirement applies with `~/.config/omac` read as the config folder: profile selection with `--profile`, the first-start scaffolding of `default.json`, and the error for a missing named profile.

Interactive website decisions SHALL be stored next to the profile, as `<config folder>/sandbox-profiles/<name>.pages.json`.

#### Scenario: First start with the variable set
- **WHEN** `XDG_CONFIG_HOME=/a/b`, `omac sandbox run` is invoked, and neither `/a/b/omac/sandbox-profiles` nor `$HOME/.config/omac/sandbox-profiles` exists
- **THEN** the built-in default is written to `/a/b/omac/sandbox-profiles/default.json` and loaded from there

#### Scenario: Missing named profile
- **WHEN** `XDG_CONFIG_HOME=/a/b` and `omac sandbox run --profile nosuch` is invoked
- **THEN** the command exits non-zero with an error naming `/a/b/omac/sandbox-profiles/nosuch.json`

#### Scenario: Pages file follows the profile
- **WHEN** `XDG_CONFIG_HOME=/a/b` and the user permanently allows a website in a session with the default profile
- **THEN** the decision is written to `/a/b/omac/sandbox-profiles/default.pages.json`
