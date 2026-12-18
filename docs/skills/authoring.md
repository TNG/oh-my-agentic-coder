---
title: Writing a skill
description: How to build a new omac skill
---

A skill is a directory containing an `omac.yaml` (runtime contract), a `SKILL.md` ([agentskills.io](https://agentskills.io/home) discovery file), and an optional sidecar script or binary under `scripts/`. For a complete working example, see [echo-rest](../contributing/echo-rest.md).

These two files are all omac needs. A skill published through the marketplace also carries a `meta.yaml`, but that file belongs to the marketplace — omac never reads it, and you do not need one to write or run an omac skill.

## omac.yaml

omac reads only the fields listed below. Other keys do not stop the skill from loading, but `omac register` names each one in a warning, so a typo does not go unnoticed:

```
[warn] omac.yaml: sidecar.secrets[0].hnit: unknown field (ignored)
```

**Top-level fields**

| Field | Required | Description |
|---|---|---|
| `name` | yes | Must match the directory name and `SKILL.md` frontmatter `name`. Only lowercase letters, digits and `-`, starting with a letter or digit (`^[a-z0-9][a-z0-9-]*$`, e.g. `my-skill`). omac ignores a skill folder with any other name, such as `My_Skill`, and prints `ignoring skill folder` at start. |
| `type` | no | Should be `skill`. |
| `version` | no | SemVer string (e.g. `0.1.0`). |
| `description` | no | One-line summary shown in `omac list`. |
| `author` | no | Author name or contact. |
| `dependencies` | no | List of other skill names this skill depends on. |

**`sidecar:` block**

| Field | Required | Default | Description |
|---|---|---|---|
| `command` | yes | — | Argv to spawn the sidecar (e.g. `["python3", "scripts/sidecar.py"]`). Path is relative to the skill root. |
| `mount` | no | `name` | URL prefix on the facade (e.g. `my-skill`). Must match `^[a-z0-9][a-z0-9-]*$`. |
| `env_passthrough` | no | `[]` | List of host env var names to forward into the sidecar. May overlap with a `secrets` entry as a keychain-unavailable fallback, but not with `config`. |
| `protocols` | no | `[]` | Informational list of protocol tags the sidecar speaks. |
| `health.path` | no | `/status` | HTTP path polled for 2xx before routes are mounted. |
| `health.initial_delay_ms` | no | `200` | Milliseconds before the first health poll. |
| `health.timeout_ms` | no | `5000` | Milliseconds before a single health request times out. |
| `health.interval_ms` | no | `500` | Milliseconds between health polls. |
| `install_scripts` | no | — | Map of OS key → relative script path (e.g. `{linux: install/install.linux.sh, macos: install/install.macos.sh}`). omac prints these paths at `omac register` time for you to run yourself; it never executes them. |
| `limits.max_body_bytes` | no | — | Largest request body, in bytes, that the facade forwards to this skill's sidecar; the limit is inclusive: a body of exactly this size is accepted, one byte more is answered with `413`. It applies to the skill's mount in every mode (`omac start`, `omac serve` and live reload). Unset or `0` means the facade-wide `facade.max_body_bytes` (10 MiB by default) applies. A negative value is rejected. |
| `limits.idle_timeout_secs` | no | — | WebSocket (upgraded) connections only: seconds with no data in either direction before the proxy closes the connection. Plain HTTP keep-alive is not affected and always uses `facade.idle_timeout_secs`. If unset or 0, `facade.idle_timeout_secs` applies (default 300); a negative value is rejected. |
| `secrets` | no | `[]` | List of credential declarations (see below). |
| `config` | no | `[]` | List of non-secret config field declarations (see below). |
| `approvals` | no | — | Which routes run without asking the user. Without the block nothing asks; with it, every route asks unless listed with `approval: none`. See [Approvals](#approvals-which-routes-run-without-asking). |

**`secrets[]` entry fields**

| Field | Required | Default | Description |
|---|---|---|---|
| `name` | yes | — | Valid env var name (`^[A-Z_][A-Z0-9_]*$`). Injected into the sidecar at start time. |
| `description` | no | — | Shown at the `omac register` prompt. |
| `required` | no | `true` | Must the field be set? |
| `pattern` | no | — | Regex the value must match. |
| `default_from_env` | no | — | Host env var to pre-fill at the prompt. |
| `multiline` | no | `false` | Allow multi-line input. |
| `hint` | no | — | Multi-line help shown under the description at the prompt, e.g. how to obtain the value. Shown again when a value does not match `pattern`. Plain text; Markdown is not rendered. |
| `docs` | no | — | File inside the skill that explains the value, with an optional section: `SKILL.md#getting-a-token`. Shown as an absolute path at the prompt. Must be a relative path to a file inside the skill directory (not a URL, not absolute, no `~`, no `..` that leaves the skill). |

**`config[]` entry fields**

| Field | Required | Default | Description |
|---|---|---|---|
| `name` | yes | — | Valid env var name (`^[A-Z_][A-Z0-9_]*$`). Injected into the sidecar at start time. |
| `description` | no | — | Shown at the `omac register` prompt. |
| `type` | no | `string` | Value type: `string`, `bool`, `int`, or `enum`. |
| `required` | no | `true` | Must the field be set? |
| `default` | no | — | Pre-filled value at the prompt; must be valid for `type`. |
| `default_from_env` | no | — | Host env var to pre-fill at the prompt. |
| `pattern` | no | — | Regex the value must match (`string` only). |
| `choices` | no | — | Allowed values list (`enum` only; required when `type: enum`). |
| `hint` | no | — | Multi-line help shown under the description at the prompt. Shown again after an invalid value. |
| `docs` | no | — | File inside the skill that explains the value, with an optional section (`docs/config.md#region`). Same rules as for secrets. |

Minimal `omac.yaml`:

```yaml
name: my-skill
type: skill
version: 0.1.0
description: One-line summary for omac list.

sidecar:
  command: ["python3", "scripts/sidecar.py"]
  mount: my-skill
  health:
    path: /status
  secrets:
    - name: MY_API_TOKEN
      description: Token for the upstream API.
      required: true
  config:
    - name: API_BASE_URL
      type: string
      default: "https://api.example.com"
```

## SKILL.md

`SKILL.md` is YAML frontmatter plus a Markdown body. omac does not parse it — the agent uses it for discovery and activation. The frontmatter fields that matter:

| Field | Required | Notes |
|---|---|---|
| `name` | yes | Must match directory name and `omac.yaml` `name`. |
| `description` | yes | 1–1024 chars. Cover both *what* the skill does and *when* the agent should use it — this is the only thing the agent sees at discovery time. Make it keyword-rich. |
| `license` | no | License name or path to a bundled file. |
| `compatibility` | no | Max 500 chars. State omac runtime version, language runtime, and any network requirements. |

The body is read by the agent when it is actively using the skill — write it as agent-facing documentation. Cover:

- **What the skill does**: expand on the `description` with enough detail for the agent to use it correctly.
- **When to use it**: help the agent decide whether this skill fits the task at hand.
- **How to call it**: the endpoints it exposes, what parameters they accept, and what they return. The agent constructs requests from this.
- **Configuration notes**: any injected config fields the agent should be aware of (e.g. fields that affect behavior).

Keep the body under 500 lines. Move detailed reference material into `references/` and link to it. See [echo-rest](../contributing/echo-rest.md) for a complete example. Validate with `skills-ref validate ./.opencode/skills/<name>`.

## Secrets and config

**Secrets** (`sidecar.secrets`) are credentials. `omac register` prompts with masked input, stores in the OS keychain under `omac/<skill>/<NAME>`, and injects into the sidecar process at start time as env vars.

**Config fields** (`sidecar.config`) are non-secret operational values. Prompted with echoing input, stored in `<workdir>/.opencode/skill-config.yaml` (mode 0600), and injected identically to secrets.

Config values are converted to string before injection: a `bool` arrives as the string `"true"` or `"false"`, an `int` as its plain decimal string, and an `enum` as the exact chosen value.

If a value is hard to find, tell the user how to get it with `hint` and `docs`:

```yaml
  secrets:
    - name: SLACK_XOXC_TOKEN
      description: Slack browser session token (xoxc-...)
      pattern: "^xoxc-.+"
      hint: |
        How to get it:
          1. Open https://app.slack.com, log in, wait until the workspace has loaded.
          2. Open the browser DevTools (F12) and copy the token of your workspace.
      docs: SKILL.md#obtaining-slack-tokens
```

`omac register` then shows:

```
── Secrets ─────────────────────────────────────────────
  SLACK_XOXC_TOKEN Slack browser session token (xoxc-...)

    How to get it:
      1. Open https://app.slack.com, log in, wait until the workspace has loaded.
      2. Open the browser DevTools (F12) and copy the token of your workspace.

    More: /home/me/.config/opencode/skills/slack/SKILL.md (section "obtaining-slack-tokens")

  ? SLACK_XOXC_TOKEN (input hidden; must match ^xoxc-.+):
```

If a `docs` value is not a file inside the skill, or the file does not exist, `omac register` warns and leaves the `More:` line out. The skill still loads and runs; `docs` is only help text. omac removes control and invisible formatting characters (such as terminal escape sequences, bidirectional-text controls and zero-width spaces) from `description`, `hint` and `docs` before printing them.

To update stored values after registration:

| Command | What it does |
|---|---|
| `omac register <skill> --reprompt-fields` | Re-prompts for all config fields of a skill. |
| `omac secrets set <skill> <NAME>` | Prompts (masked) for a new value for the named secret and stores it in the keychain. `<NAME>` is the env var name declared under `sidecar.secrets` (e.g. `MY_API_TOKEN`). |
| `omac secrets unset <skill> <NAME>` | Removes a secret from the keychain. |
| `omac secrets list <skill>` | Lists all declared secrets and whether each is present in the keychain. |
| `omac secrets import <skill> --from <file>` | Bulk-imports secrets from a `KEY=VALUE` file into the keychain. |

To inspect what omac would inject for a skill, run `omac config show <skill>` (add `--json` for machine-readable output). It prints each config value with its source. Secrets are never shown in full — you get a short fingerprint (a truncated hash like `sha256:a1b2c3…`) that confirms a value is set and lets you check two setups share the same one. `omac config get <skill> <field>` prints one resolved config value.

For non-interactive setup (CI), skip the prompts: pass `--no-fields` / `--no-secrets`, and supply values with `--fields-from <file>` / `--secrets-from <file>`, or `OMAC_CONFIG_<NAME>` environment variables.

## Sidecar

The sidecar is an HTTP server that runs outside the agent sandbox. When omac starts your skill, it:

1. Picks a free port and injects it — along with credentials, facade URLs, and other context — into the sidecar process via environment variables.
2. Spawns the sidecar process.
3. Polls the health endpoint until it gets a 2xx, then mounts routes through the facade.

The agent inside the sandbox reaches the sidecar through the facade only — it never has direct access to the sidecar or its credentials.

Your sidecar must:

- **Bind on `127.0.0.1:<SIDECAR_PORT>`, never `0.0.0.0`.** omac picks the port and tells you via `$SIDECAR_PORT` — bind there so omac knows where to find you. Binding on all interfaces would expose the sidecar and its injected credentials beyond the local machine.
- **Implement the health endpoint** at `health.path` (default `/status`; configure in `omac.yaml`). Return any 2xx (e.g. `{"ok": true}`). omac will not serve traffic until this succeeds.
- **Never expose secrets** in response bodies or log lines.
- **Hand the agent no path in the temp directory.** The sidecar runs outside the sandbox and sees the host's temp directory. The agent cannot read files there: a session has a temp folder of its own. Return the content in the response, or write the file into the project directory (`$OMAC_WORKDIR`).

**Defining routes.** Your sidecar is an ordinary HTTP server, so define a handler for each path your skill needs (for example `GET /status`). The agent reaches it through omac at `$OMAC_MY_SKILL_BASE/status`, where `$OMAC_MY_SKILL_BASE` is the base URL the agent uses to reach your skill (see [How the agent reaches your skill](#how-the-agent-reaches-your-skill) below). 
Before forwarding the request, omac strips your skill's mount prefix (`/my-skill`, the `mount` value from your `omac.yaml`), so your sidecar receives the bare path `/status`. Register your handlers for those bare paths: a handler for `/my-skill/status` would never be reached.

**Streaming responses.** If a route streams results instead of returning them all at once (for example Server-Sent Events), set these in your sidecar's handler yourself: `Content-Type: text/event-stream`, no `Content-Length`, and a flush after each event. What omac does automatically is forward a `text/event-stream` response to the agent without buffering, so each event arrives as you send it. See the `/tick` route in [echo-rest](../contributing/echo-rest.md) for a working example.

**Python sidecars.** `http.server`'s `ThreadingHTTPServer` does a reverse-DNS lookup when it binds, which can stall startup by about 35 seconds on macOS. echo-rest's `sidecar.py` shows the one-line `server_bind` override that avoids it.

## Approvals: which routes run without asking

With an `approvals` block in `omac.yaml`, omac asks the user before it forwards a request to your sidecar, except for the routes you list with `approval: none`. omac does this in the facade (the proxy that sits between the sandbox and your sidecar), outside your code. The block is part of the [registered snapshot](#registering-the-skill-snapshot): editing it in the workdir changes nothing until the skill is registered again.

```yaml
sidecar:
  mount: my-skill
  approvals:
    endpoints:
      - match: "GET /status"
        approval: none
      - match: "POST /send"
        approval: required
        description: "Sends a message"
```

A `description` can name a query parameter with a `{name}` token, e.g.
`"Creates page {title} in space {space}"`. `name` may use letters, digits
and `_`. omac fills each token in with that parameter's decoded value from
the actual request before showing the dialog, in quotes: the dialog reads
`Creates page "My New Page" in space "TEAM"`. That way it reads as a
sentence about this specific call instead of a generic template, and the
user can tell the filled-in values from your own words.

A `{name}` is left as the literal token — never substituted, never
masked — whenever omac cannot be sure which value the sidecar will
actually use: the parameter is absent, present only as a bare key with no
`=`, repeats (including once bare and once with a value), or a different
key uses it under array notation (`name[]`, `name[0]`, the convention
several sidecar frameworks fold into one value under `name`). Only once
none of that applies does omac check whether the name reads as
credential-like; if it does, `***` is substituted instead of the value —
the same masking the `Query:` line itself gets, so a secret is never shown
in one line and masked in the other.

Because this makes part of `Declared:` agent-supplied (the request's own
query, not your static text), treat a description with placeholders the
same way you treat the query itself: a reasonable sentence, not a promise
that every word in it came from you.

**What asks**

- **Unlisted routes ask.** With the block present, a request that matches no entry asks the user, the same as `approval: required`. omac does not read your code: a route you add and forget to declare asks, it is not open.
- **Without the block, nothing asks.** `omac register` says so. An empty block (`endpoints: []`, or `approvals:` with no value) is different: every route asks.
- **`approval: none`** forwards the request. **`approval: required`** holds it and shows the user a dialog. `none` is not allowed on `ANY` or on a `**` path, so a catch-all always asks.
- **Your `SKILL.md` does not ask.** A `GET` of the mount root that omac answers with the registered `SKILL.md` never reaches your sidecar.
- **Split by what a route can do.** A route that can do everything (a generic passthrough such as a raw API or a command runner) is always `required`: omac cannot see inside the body, so the user decides per call. Offer subsets as separate routes instead, for example a read-only route and a write route, and enforce the subset in the sidecar (refuse what does not belong on the route). A subset route that can only read is `none`; one that can send, change or delete is `required`.

**Writing `match`**

- `match` is `<METHOD> <path>`. The method is upper case: `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` or `ANY`. The path is relative to the mount.
- A path segment is a literal (ASCII letters and digits, `.`, `_`, `~`, `-`; a segment such as `café` can only be matched by `{name}` or `**`), `{name}` for exactly one non-empty segment, or `**` for the rest of the path, including nothing, and only as the last segment. No regular expressions, and the query string is not matched.
- An entry covers exactly what it says. `GET /status` does not cover `HEAD /status` or `GET /status/` (trailing slash). List each spelling your sidecar accepts: if it serves a tool at both `/tools/x` and `/x`, declare both. A `match` cannot end in `/`, so a request with a trailing slash always asks; have your clients call the path without it.
- Literal segments match case-sensitively, but many sidecars ignore case (Express does by default). So that `/files/SECRET` cannot slip through `GET /files/{name}: none` to a handler declared `GET /files/secret: required`, a request asks when the most specific entry that matches it ignoring case is `required`. Two entries that differ only in letter case (`GET /files/Public` and `GET /files/public`) are an error.
- **Most specific wins**: compared segment by segment, a literal beats `{name}`, and an exact path beats a `**` that would match nothing (`GET /a` beats `GET /a/**` for a request to `/a`). If the paths tie, a concrete method beats `ANY`. Two entries of the same shape are an error.
- Unknown keys in the block, a misspelled block name such as `aprovals:` (also at the top level or pulled in with `<<`), or any other `approval` value stop the registration, so a typo cannot silently turn the dialog off. `omac start` and `omac serve` refuse such a skill too, where other unknown keys are only ignored. To keep an anchor next to the block, give its key an `x-` prefix (`x-approvals: &safe {...}`).

**What the user sees and answers**

- The dialog shows what omac itself saw (method, cleaned path, query, and whether the request opens a WebSocket) and your `description`, one sentence. Credential-like query values are masked. Query keys and values, and the values substituted into `description`, are URL-decoded for readability (`%20` as a space, `+` as the space an HTML form submits), but only up to ASCII: a non-ASCII character stays percent-encoded (`ä` as `%C3%A4`), so a letter from another script that resembles a Latin one (Cyrillic `о` for `o`) cannot pass as normal text, and the method and path stay percent-encoded for the same reason. A decoded `&`, `=` or `%` is re-escaped so it cannot be mistaken for another `key=value` pair once shown in the `Query:` line's own `key=value&key=value` layout; this re-escaping does not apply to `description` or a value substituted into it, since that line is prose with no such structure to forge. A substituted value is quoted (`Creates page "My New Page"`) and cut at 60 characters, and the description is cut at 200 characters before the values are filled in, so one long value cannot push the rest of your sentence out of view. Every value — the decoded query, `description`, and the values substituted into its `{name}` tokens — has its line breaks and other control/format characters flattened to spaces, so the agent cannot add a line that looks like omac's. The request body is not shown.
- The user can answer once, for the session, or always. "For the session" and "always" cover everything the matched entry covers, and the dialog names the entry when it is wider than the request. For an unlisted route, and for an entry on `ANY` or a `**` path, they cover only that exact method and path: allowing `GET /messages/123` does not allow `GET /messages/124`. Declare `GET /messages/{id}` if one answer should cover them all.
- Only "always" is stored, on the host. It belongs to one project directory and to the entry's `match` text: rewording an entry, or using the skill in another project, asks again. In `omac serve`, a skill registered user-global is one route shared by all projects, so its "always" answers cover all projects too; the dialog does not name the project. The user lists and removes "always" answers with `omac approvals list` and `omac approvals revoke <id>`.
- "For the session" and "deny everything from this skill" are kept in memory until `omac start` or `omac serve` stops; for `omac serve` that can be days. A plain "Deny" applies to that one request, so the next call asks again.
- Other choices in the dialog, its wording and its timeout are omac's choice and can change; do not rely on them.

**What the agent gets back**

| Status | `X-Omac-Reason` | When |
|---|---|---|
| `403` | `approval-denied` | The user said no. |
| `403` | `approval-timeout` | Nobody answered in time. |
| `503` | `approval-unavailable` | No dialog can be shown, e.g. a host without a display or a dialog program that fails. In `omac serve`, also a request omac cannot tie to a project. |
| `400` | `invalid-path` | The path is ambiguous: an encoded `/` or `\`, a raw `\`, a `;` (raw or `%3B`), or an encoded control character such as `%00`. |
| `400` | none | Invalid percent-encoding (`%zz`) or a raw control character. The HTTP server refuses these before omac sees the request. |

**How omac reads a request**

- omac cleans the path before it matches and forwards that same cleaned path (dot segments, `//`, percent-encoded forms), and removes `X-HTTP-Method-Override` style headers (also spelled with `_`) so the sidecar runs the method that was approved. omac does not read the query or body, so your sidecar must not honour a method override there either, such as a `_method=DELETE` parameter that Rack, Laravel or Symfony accept by default.
- A held request still streams its response. A WebSocket upgrade is decided once, when it connects; frames are not checked. The connection is closed after `limits.idle_timeout_secs` without data, and when the skill's route is removed or replaced (a reload, or a directory deactivated in `omac serve`), so clients should reconnect.
- An omac that predates this block ignores it and forwards every call. Do not publish a skill that relies on it before a release that has it.

## Environment variables injected into the sidecar

omac sets the injected variables in the sidecar process before spawning it.

For example, if your `omac.yaml` declares a secret `MY_API_TOKEN` and a config field `API_BASE_URL`, they arrive in your sidecar as plain env vars:

```python
import os

token   = os.environ["MY_API_TOKEN"]   # from the OS keychain
api_url = os.environ["API_BASE_URL"]   # from skill-config.yaml

# pass directly to whatever HTTP client you use
```

| Variable | How your sidecar uses it |
|---|---|
| `SIDECAR_PORT` | Bind your HTTP server on `127.0.0.1:<SIDECAR_PORT>`. |
| `SIDECAR_SKILL` | Your skill's name — prefix log lines with it for easier debugging. |
| `OMAC_WORKDIR` | Absolute path of the project directory omac was invoked in — use when your sidecar needs to read or write project files. |
| Each declared secret name | The credential value (from the OS keychain) — pass to your upstream API client, as in the example above. |
| Each declared config field name | The config value — use for non-secret settings like base URLs, regions, or feature flags. |

## How the agent reaches your skill

The agent uses the variables it receives to reach your skill through the facade:

| Variable | Value |
|---|---|
| `OMAC_<MOUNT>_BASE` | TCP base URL for your skill, e.g. `http://127.0.0.1:<port>/my-skill`. `<MOUNT>` is your `mount` value uppercased with dashes turned into underscores (`my-skill` → `OMAC_MY_SKILL_BASE`). **Prefer this form.** |
| `OMAC_<MOUNT>_SOCKET_BASE` | The same route over omac's Unix socket. It has lower overhead, but the socket is blocked under the macOS sandbox, so use it only where you know it's reachable, not as the default. |
| `OMAC_FACADE_TOKEN` | Bearer token required on every request to `OMAC_<MOUNT>_BASE` (or `OMAC_BASE`): send it as the header `X-Omac-Facade-Token: $OMAC_FACADE_TOKEN`, or the facade answers 401. The Unix-socket transport needs no token. |

Write your endpoint examples in `SKILL.md` using `$OMAC_<MOUNT>_BASE` so the agent calls your skill over the preferred transport. The sandbox briefing tells the agent to attach the token header to facade calls, so your examples work either way — but including the header in the example keeps an agent that copies the command verbatim from hitting the 401:

```bash
curl -H "X-Omac-Facade-Token: $OMAC_FACADE_TOKEN" "$OMAC_MY_SKILL_BASE/status"
```

Skills are harness-agnostic.

## Discovery roots

Place the skill directory under one of these roots. Priority rules: workdir-local beats user-global; within each layer, the harness's own base beats the shared `.agents` base.

**OpenCode** — own base is `.opencode/skills`:

1. `<workdir>/.opencode/skills/<name>/`
2. `<workdir>/.agents/skills/<name>/`
3. `~/.config/opencode/skills/<name>/`
4. `~/.config/agents/skills/<name>/`
5. `~/.opencode/skills/<name>/` (legacy flat layout)
6. `~/.agents/skills/<name>/` (legacy flat layout)

**Claude Code** — own base is `.claude/skills`:

1. `<workdir>/.claude/skills/<name>/`
2. `<workdir>/.agents/skills/<name>/`
3. `~/.config/claude/skills/<name>/`
4. `~/.config/agents/skills/<name>/`
5. `~/.claude/skills/<name>/` (legacy flat layout)
6. `~/.agents/skills/<name>/` (legacy flat layout)

The other harnesses follow the same pattern with their own base directory (plus a user-global equivalent): **Copilot** `.copilot/skills`, **Codex** `.codex/skills`, **Pi** `.pi/skills`, **CodeWhale** `.agents/skills`. The shared `.agents/skills` is in scope for every harness.

`$XDG_CONFIG_HOME` replaces `~/.config` when set. Use `.agents/skills/` if you want the skill available regardless of which harness is active.

## Registering: the skill snapshot

When you run `omac register`, omac copies your skill directory. It always runs the sidecar from that copy, never from your project directory. Two practical rules follow:

- **Install dependencies before you register.** Anything added afterwards (a `pip install`, `npm install`, or vendored library) is not in the copy, so the sidecar won't find it. Run `omac register` again after changing dependencies.
- **Don't write files relative to the current directory.** They land in omac's private copy, which is invisible to the agent and discarded on the next register. To read or write files in the project, use the absolute path in `$OMAC_WORKDIR`.

## What `omac start` checks

Before launching, `omac start` compares the skills on disk against what you registered. It refuses to start, and prints the exact fix, if it finds any of:

- An **unregistered** skill directory. Run `omac register <skill>`.
- A registered skill whose files **changed since you registered it** (bundle drift). Review the change, then re-register with `omac register <skill> --force`.
- A **required config field** with no value. Run `omac register <skill> --reprompt-fields`.
- A **config value you never approved** in `<workdir>/.opencode/skill-config.yaml`. The agent can write that file, so omac only accepts a value from it if it matches what you approved at `omac register`. For example, if `GH_ALLOW_WRITE` was `false` when you registered and the file now says `true`, the skill is refused. Run `omac register <skill> --reprompt-fields` to approve the current values; the prompt prints each stored value (and any workdir override), so check it before pressing Enter. Skills registered before omac v0.10.0 (or added with `--auto-register-skills`) have no approval on record yet, so they need this once if they keep values in that file.

If the folder of a registered skill was deleted, omac removes the registration and continues. Its stored secrets and settings stay. This covers only the skills the started harness loads: `omac start claude` leaves a deleted skill under `.opencode/skills` registered.

## Develop and test

To iterate quickly, run everything outside the sandbox with a shell in place of the agent:

```bash
omac register my-skill                 # register first, and again after each change
omac start --no-sandbox --inner bash
# then, in the shell it drops you into:
curl -H "X-Omac-Facade-Token: $OMAC_FACADE_TOKEN" "$OMAC_MY_SKILL_BASE/status"
```

`--no-sandbox` skips the OS sandbox and runs your command directly. `--inner bash` replaces the agent with a shell, so you can call the skill by hand. Your sidecar and the facade still start normally.

If a call returns HTTP `503` with the header `X-Omac-Reason: sidecar-down`, your sidecar failed to start or crashed. omac captures its output (stdout and stderr) in the session's runtime directory. Read it in another terminal, outside the session: with the builtin sandbox runtime the agent cannot read that directory, and inside the session `TMPDIR` is the session's own temp folder.

```bash
# omac creates one omac-<random> directory per session; if only one is running:
cat "$TMPDIR"/omac/omac-*/logs/<skill>.log            # macOS
cat "$XDG_RUNTIME_DIR"/omac/omac-*/logs/<skill>.log   # Linux
```

On Linux without `XDG_RUNTIME_DIR` the directory is `~/.local/state/omac/run` instead of `$XDG_RUNTIME_DIR/omac`.

**Too many requests at once.** omac forwards at most 32 requests at a time to one sidecar and queues the rest. The limit is fixed and applies to each sidecar separately. If a call returns HTTP `503` with `X-Omac-Reason: sidecar-busy` and `Retry-After: 1`, your sidecar already had 32 requests in flight and this request waited 5 seconds without getting a turn. Retry after the pause, or make slow routes return sooner. A `text/event-stream` response stops counting as soon as its headers arrive. Every other response counts until it is complete, so long polls, chunked streams and large downloads each hold one of the 32 for their whole duration. `GET` requests to your `health.path` and WebSocket connections do not count.

Because omac runs the skill from the copy made at register time (see above), re-run `omac register` after editing the skill so your changes take effect.

## Pre-shipping checklist

- `SKILL.md` frontmatter has `name` and `description`; `skills-ref validate` passes; `name` matches the directory name and `omac.yaml`.
- `SKILL.md` `description` covers both *what* and *when*; body is under 500 lines.
- `omac.yaml` validates: `omac register --no-secrets <name>` succeeds.
- `command:` in `omac.yaml` is a relative path (e.g. `scripts/sidecar.py`). Sidecar binds on `127.0.0.1:$SIDECAR_PORT` only — verify after `omac start` with `ss -tlnp` (Linux) or `netstat -an` (macOS) and check the address is not `0.0.0.0`.
- `GET <health.path>` (e.g. `GET /status`) returns any 2xx.
- All credentials declared under `secrets:`, not `env_passthrough`.
- No secret value appears in any response body or log line.
- Install scripts (`install/install.macos.sh`, `install/install.linux.sh`) are executable (`chmod +x`), idempotent (run twice, same result), and exit non-zero on missing prerequisites. For a platform you cannot run: `ls -la install/` shows whether the scripts are executable (look for `x` in the permissions column) and `bash -n <script>` checks syntax.
- If the skill can send, delete or otherwise change things, it declares `approvals` with those endpoints `required`, offers read-only access on its own route marked `none`, and keeps every do-everything route `required`; `omac register` reports the counts.
- Smoke-tested end-to-end with `omac start` (sandboxed) and the agent reaching the sidecar via `$OMAC_<MOUNT>_BASE`.
