# protected-file-watch Specification

## Purpose

Define what the mid-session protected-file watch reports. The launch-time
mask, the deny patterns and the audit trail are described in
`docs/security.md`; this capability covers only the notice the user sees
while a session runs.

## Requirements

### Requirement: The session scratch directories are scanned but not reported

The scratch directories of a session are the temp directory and, on macOS,
the cache directory that the launcher created for it. The watch SHALL keep
scanning them, SHALL keep each detection in the facade's protected set and in
the audit log, and SHALL NOT report paths below them in a decision dialog, an
informational dialog, a notification, or the session-end report.

The exemption SHALL apply only to paths below exactly these directories, with
the separator boundary respected on both the directory and its canonical
form.

#### Scenario: Agent writes a dotenv file in its scratch directory

- **WHEN** the sandboxed agent creates `$TMPDIR/<clone>/.env` and
  `$TMPDIR` is the directory this launch created
- **THEN** no decision dialog and no notification appears for that path
- **AND** the session-end report does not list it
- **AND** the audit log contains one `protected-file-watch` event for it
- **AND** `GET /sandbox/denied` still reports it as protected

#### Scenario: Agent writes a dotenv file in its cache directory (macOS)

- **WHEN** a tool in the session creates a `.env` below the cache directory
  this launch created
- **THEN** it is treated like one below `$TMPDIR`: audited, not reported

#### Scenario: A path outside the scratch directory still warns

- **WHEN** the agent creates `<workdir>/.env` in the same tick
- **THEN** the file is reported through the unchanged dialog flow

#### Scenario: Shared prefix does not match

- **WHEN** the scratch directory is `.../omac-sandbox-tmp-1`
- **AND** a detected path is `.../omac-sandbox-tmp-10/.env`
- **THEN** the path is reported

#### Scenario: A link out of the directory still warns

- **WHEN** a file inside the scratch directory is a symlink to a protected
  file outside it
- **THEN** the path is reported, because containment follows the target

#### Scenario: A link into the directory still warns

- **WHEN** a protected-pattern symlink outside the scratch directory points
  to a file inside it
- **THEN** the path is reported, because the link is a new protected file
  in the folder that holds it

#### Scenario: The directory is replaced with a link to a broader tree

- **WHEN** a process with write access to the parent replaces the scratch
  directory with a symlink to another folder
- **AND** a protected file appears in that folder
- **THEN** the path is reported, because the root was resolved once at
  launch and is compared without resolving it again

#### Scenario: Another process of the same user writes there

- **WHEN** a same-user process that knows the path writes a protected file
  into the scratch directory (for example a program outside a sandbox)
- **THEN** the path is not reported, because the writer already had the
  content
- **AND** the audit log still records it

#### Scenario: Native launch without a scratch directory

- **WHEN** a native launch calls the watch without the directory it
  created
- **THEN** the watch does not start and the launch fails with an error
  naming the missing directory
