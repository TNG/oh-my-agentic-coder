#!/usr/bin/env python3
"""Tests for check-docs.py, each on a throwaway repo layout."""

import importlib.util
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-docs.py"
spec = importlib.util.spec_from_file_location("check_docs", SCRIPT)
check_docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_docs)

FORM = """\
name: Bug report
body:
  - type: markdown
    attributes:
      value: |
        See [the rules]({link}) first.
"""


def problems_for(files: dict[str, str]) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        layout = {"README.md": "# Readme\n", "COLLABORATION.md": "# Rules\n", **files}
        for name, text in layout.items():
            path = repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        problems, _ = check_docs.check(repo)
        return problems


def expect(name: str, problems: list[str], *fragments: str) -> None:
    if len(problems) != (1 if fragments else 0) or any(
        fragment not in problems[0] for fragment in fragments
    ):
        raise SystemExit(f"{name}: expected {fragments or 'no problem'}, got {problems}")


def form(link: str) -> dict[str, str]:
    return {".github/ISSUE_TEMPLATE/bug.yml": FORM.format(link=link)}


expect(
    "form with an absolute link",
    problems_for(form("https://github.com/o/r/blob/main/COLLABORATION.md")),
)
expect(
    "form with a link that resolves on disk only",
    problems_for(form("../../COLLABORATION.md")),
    "bug.yml",
    "absolute URLs",
)
expect(
    "form with a repo-root link",
    problems_for(form("COLLABORATION.md")),
    "bug.yml",
    "absolute URLs",
)
expect(
    "form with a relative link in angle brackets",
    problems_for(form("<../../COLLABORATION.md>")),
    "bug.yml",
    "absolute URLs",
)
expect(
    "form with an absolute link in angle brackets",
    problems_for(form("<https://github.com/o/r/blob/main/COLLABORATION.md>")),
)
expect(
    "page with a relative link",
    problems_for({"docs/usage/a.md": "[rules](../../COLLABORATION.md#rules)\n"}),
)
expect(
    "page in a docs subfolder with a dead link",
    problems_for({"docs/usage/a.md": "[gone](./gone.md)\n"}),
    "docs/usage/a.md",
    "gone.md",
)
expect(
    "AGENTS.md pointing at a removed issue form",
    problems_for({"AGENTS.md": "[form](./.github/ISSUE_TEMPLATE/issue.yml)\n"}),
    "AGENTS.md",
    "issue.yml",
)
NEW_ISSUE = "https://github.com/TNG/oh-my-agentic-coder/issues/new"


def page_linking(url: str) -> dict[str, str]:
    return {
        **form("https://example.com"),
        ".github/ISSUE_TEMPLATE/config.yml": "blank_issues_enabled: false\n",
        "docs/a.md": f"[file]({url})\n",
    }


expect(
    "new-issue link naming an existing form",
    problems_for(page_linking(f"{NEW_ISSUE}?template=bug.yml")),
)
expect(
    "new-issue link naming a missing form",
    problems_for(page_linking(f"{NEW_ISSUE}?template=issue.yml")),
    "docs/a.md",
    "issue.yml",
)
expect(
    "new-issue link naming a missing form after other parameters",
    problems_for(page_linking(f"{NEW_ISSUE}?labels=bug&template=issue.yml&title=x")),
    "docs/a.md",
    "issue.yml",
)
expect(
    "new-issue link naming the form config",
    problems_for(page_linking(f"{NEW_ISSUE}?template=config.yml")),
    "docs/a.md",
    "config.yml",
)
expect(
    "new-issue link of another repository",
    problems_for(page_linking("https://github.com/other/project/issues/new?template=bug_report.yml")),
)
expect("issue-form config is not a form", problems_for({".github/ISSUE_TEMPLATE/config.yml": "x: '[a](b)'\n"}))

print("[ok] check-docs tests pass")
