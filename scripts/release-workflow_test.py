#!/usr/bin/env python3
"""Guard the release workflow: Slack notification policy, LLM summary request, tag pinning."""

import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def extract_job(workflow: str, name: str) -> str:
    job = re.search(
        rf"^  {re.escape(name)}:\n(?P<body>.*?)(?=^  \S|\Z)",
        workflow,
        re.M | re.S,
    )
    if not job:
        raise SystemExit(f"release workflow has no {name} job")
    return job.group("body")


def extract_step_script(job: str, step_id: str) -> str:
    lines = job.splitlines()
    try:
        id_index = next(
            index
            for index, line in enumerate(lines)
            if line.strip() == f"id: {step_id}"
        )
    except StopIteration:
        raise SystemExit(f"release workflow has no {step_id} step") from None

    id_indent = len(lines[id_index]) - len(lines[id_index].lstrip())
    step_start = next(
        (
            index
            for index in range(id_index, -1, -1)
            if len(lines[index]) - len(lines[index].lstrip()) < id_indent
            and lines[index].lstrip().startswith("- ")
        ),
        None,
    )
    if step_start is None:
        raise SystemExit(f"release workflow cannot locate the {step_id} step")

    step_indent = len(lines[step_start]) - len(lines[step_start].lstrip())
    step_end = next(
        (
            index
            for index in range(id_index + 1, len(lines))
            if len(lines[index]) - len(lines[index].lstrip()) == step_indent
            and lines[index].lstrip().startswith("- ")
        ),
        len(lines),
    )
    step = lines[step_start:step_end]
    try:
        run_index = next(
            index
            for index, line in enumerate(step)
            if re.fullmatch(r"\s*run:\s*\|[+-]?\s*", line)
        )
    except StopIteration:
        raise SystemExit(
            f"release workflow {step_id} step has no run block"
        ) from None

    run_indent = len(step[run_index]) - len(step[run_index].lstrip())
    script_lines = []
    for line in step[run_index + 1 :]:
        indent = len(line) - len(line.lstrip())
        if line.strip() and indent <= run_indent:
            break
        script_lines.append(line)
    script = textwrap.dedent("\n".join(script_lines))
    if not script.strip():
        raise SystemExit(f"release workflow {step_id} run block is empty")
    return script


def main() -> int:
    workflow = (REPO / ".github/workflows/release.yml").read_text()
    goreleaser = extract_job(workflow, "goreleaser")

    outputs = re.search(
        r"^    outputs:\s*\n(?P<body>(?:      .*\n?)+)", goreleaser, re.M
    )
    output_mapping = (
        re.search(
            r"^      prerelease:\s*"
            r"\$\{\{\s*steps\.classify_release\.outputs\.prerelease\s*\}\}\s*$",
            outputs.group("body"),
            re.M,
        )
        if outputs
        else None
    )
    if not output_mapping:
        raise SystemExit(
            "goreleaser must expose steps.classify_release.outputs.prerelease "
            "as the prerelease job output"
        )

    classifier_script = extract_step_script(goreleaser, "classify_release")
    with tempfile.TemporaryDirectory() as temp_dir:
        output = Path(temp_dir) / "github-output"
        for version, expected_prerelease in {
            "v1.2.3": "false",
            "v1.2.3-rc1": "true",
            "v1.2.3+build-1": "false",
            "v1.2.3-rc1+build-2": "true",
        }.items():
            output.unlink(missing_ok=True)
            env = os.environ | {"VERSION": version, "GITHUB_OUTPUT": str(output)}
            subprocess.run(
                ["bash", "-e"],
                input=classifier_script,
                text=True,
                env=env,
                check=True,
            )
            values = dict(
                line.split("=", 1) for line in output.read_text().splitlines()
            )
            if values.get("prerelease") != expected_prerelease:
                raise SystemExit(
                    f"release classifier returned prerelease={values.get('prerelease')} "
                    f"for {version}, want {expected_prerelease}"
                )

    notify = extract_job(workflow, "notify")
    condition_block = re.search(
        r"^    if:\s*[>|][+-]?\s*\n(?P<condition>(?:      .*\n?)+)",
        notify,
        re.M,
    )
    if not condition_block:
        raise SystemExit("release notify job has no multiline condition")
    condition = " ".join(condition_block.group("condition").split())
    required_branches = (
        "(github.event_name == 'push' && "
        "needs.goreleaser.outputs.prerelease != 'true')",
        "(github.event_name == 'workflow_dispatch' && !inputs.dry_run)",
    )
    missing = [branch for branch in required_branches if branch not in condition]
    if missing:
        raise SystemExit(
            "release notify condition is missing required policy branch(es): "
            + ", ".join(missing)
        )

    print("release notify condition skips prerelease tag pushes")

    check_summary_request(notify)
    print("release summary has its own model, room for reasoning, and warns on fallback")

    check_release_tags(goreleaser)
    print("release tag pinning picks the pushed tag and the previous final tag")
    return 0


MIN_SUMMARY_MAX_TOKENS = 8000


def check_summary_request(notify: str) -> None:
    """Guard the LLM release summary against the failures in #551."""
    budget = re.search(r"^\s*summary_max_tokens=(\d+)\s*$", notify, re.M)
    if not budget:
        raise SystemExit("release notify job must set summary_max_tokens=<n>")
    if int(budget.group(1)) < MIN_SUMMARY_MAX_TOKENS:
        raise SystemExit(
            f"summary_max_tokens={budget.group(1)} leaves a reasoning model no room "
            f"to answer; use at least {MIN_SUMMARY_MAX_TOKENS}"
        )
    for wiring in ('--argjson max_tokens "$summary_max_tokens"', "max_tokens:$max_tokens"):
        if wiring not in notify:
            raise SystemExit(
                f"release summary request must contain {wiring!r}, "
                "so summary_max_tokens is the budget that is sent"
            )
    literal = re.search(r"""max_(?:completion_)?tokens["']?\s*:\s*\d+""", notify)
    if literal:
        raise SystemExit(
            f"release summary request hard-codes {literal.group(0)}; "
            "pass $summary_max_tokens instead"
        )
    if not re.search(
        r"^\s*E2E_MODEL:\s*\$\{\{\s*github\.event\.inputs\.model\s*\|\|\s*'[^']+'\s*\}\}\s*$",
        notify,
        re.M,
    ):
        raise SystemExit(
            "release notify job must give E2E_MODEL its own default model, "
            "so an E2E model pin change cannot silently change the release summary"
        )
    if not re.search(r"^\s*E2E_MODEL_FALLBACK:\s*auto\s*$", notify, re.M):
        raise SystemExit(
            "release notify job must set E2E_MODEL_FALLBACK to auto, "
            "so the E2E fallback chain cannot take over the release summary"
        )
    if "model=${answered_by:-$model}" not in notify:
        raise SystemExit(
            "release summary must credit the model that answered, "
            "so a fallback to auto shows which model wrote the summary"
        )
    if "::warning::LLM returned no content" not in notify:
        raise SystemExit(
            "release summary fallback on an empty reply must emit a ::warning:: annotation"
        )
    check_unusable_reply_warns(notify)


def check_unusable_reply_warns(notify: str) -> None:
    payload_script = re.search(r"<<'PY'\n(.*?)\n\s*PY\n", notify, re.S)
    if not payload_script:
        raise SystemExit("release notify job has no Slack payload script")
    result = subprocess.run(
        [sys.executable, "-", ":tada:", "v1.2.3", "minor", "https://example.invalid/v1.2.3"],
        input=textwrap.dedent(payload_script.group(1)),
        env={**os.environ, "BODY": "", "LLM": "Here are the highlights.", "MODEL": "m"},
        capture_output=True,
        text=True,
    )
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        payload = None
    if result.returncode != 0 or not isinstance(payload, dict):
        raise SystemExit(
            "release Slack payload must stay valid JSON on an unparsable LLM reply; "
            f"got stdout {result.stdout!r}, stderr {result.stderr!r}"
        )
    if not result.stderr.startswith("::warning::"):
        raise SystemExit(
            "release summary fallback on an unparsable reply must emit a "
            f"::warning:: annotation on stderr; got {result.stderr!r}"
        )
    if "Summarized by" in payload.get("footer", ""):
        raise SystemExit(
            "release Slack footer must not credit a model when the LLM reply was unusable"
        )


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def check_release_tags(goreleaser: str) -> None:
    """Guard #350: an RC and the final release on the same commit."""
    if not re.search(
        r"^\s*id: release_tags\s*\n\s*if: github\.ref_type == 'tag'\s*$",
        goreleaser,
        re.M,
    ):
        raise SystemExit(
            "release_tags step must run only for tag refs "
            "(if: github.ref_type == 'tag'), so branch dry runs stay unpinned"
        )
    if goreleaser.index("id: release_tags") > goreleaser.index("name: Run GoReleaser"):
        raise SystemExit("release_tags step must run before GoReleaser")

    script = extract_step_script(goreleaser, "release_tags")
    with tempfile.TemporaryDirectory() as temp_dir:
        repo = Path(temp_dir) / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        ident = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]

        def commit_and_tag(*tags: str) -> None:
            git(repo, *ident, "commit", "-q", "--allow-empty", "-m", "c")
            for tag in tags:
                git(repo, *ident, "tag", "-a", tag, "-m", tag)

        commit_and_tag("v0.8.0")
        commit_and_tag("v0.9.0")
        commit_and_tag("v0.10.0-rc.1")
        # RC and final release on the same commit (the #350 case).
        commit_and_tag("v0.10.0-rc.2", "v0.10.0")
        # A newer final tag on a later commit must never become "previous".
        commit_and_tag("v0.11.0")

        env_file = Path(temp_dir) / "github-env"
        cases = {
            ("v0.10.0", "false"): {
                "GORELEASER_CURRENT_TAG": "v0.10.0",
                "GORELEASER_PREVIOUS_TAG": "v0.9.0",
            },
            ("v0.10.0-rc.2", "true"): {"GORELEASER_CURRENT_TAG": "v0.10.0-rc.2"},
            ("v0.8.0", "false"): {"GORELEASER_CURRENT_TAG": "v0.8.0"},
        }
        for (version, prerelease), want in cases.items():
            env_file.write_text("")
            env = os.environ | {
                "VERSION": version,
                "PRERELEASE": prerelease,
                "GITHUB_ENV": str(env_file),
            }
            subprocess.run(
                ["bash", "-e"],
                input=script,
                text=True,
                env=env,
                cwd=repo,
                check=True,
                capture_output=True,
            )
            got = dict(
                line.split("=", 1) for line in env_file.read_text().splitlines()
            )
            if got != want:
                raise SystemExit(
                    f"release_tags for {version} (prerelease={prerelease}) "
                    f"set {got}, want {want}"
                )


if __name__ == "__main__":
    sys.exit(main())
