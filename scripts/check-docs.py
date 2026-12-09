#!/usr/bin/env python3
"""Guardrails for the prose docs.

Four checks, all cheap enough for the Lint job:

1. README.md stays an entry point, not a manual. It is capped at
   MAX_README_LINES; details belong in docs/ (see issue #190). The
   README-onboarding e2e hands an agent nothing but README.md, so the cap is
   deliberately generous — install, prerequisites and quickstart must fit.
2. Every relative Markdown link in the tracked prose docs resolves, including
   its `#anchor`. Splitting the README across docs/ only stays useful while the
   cross-links are live.
3. Issue forms link with absolute URLs only. GitHub renders a form on the
   page /OWNER/REPO/issues/new, so a relative link never reaches a repo file,
   however it is written.
4. Every link to this repository's new-issue page with a `template=<file>`
   parameter names an existing issue form.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

MAX_README_LINES = 400

REPO = Path(__file__).resolve().parent.parent
ISSUE_FORMS = Path(".github") / "ISSUE_TEMPLATE"

LINK = re.compile(r"\[(?:[^\]]*)\]\(([^)\s]+)\)")
HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
ISSUE_FORM_LINK = re.compile(
    r"github\.com/TNG/oh-my-agentic-coder/issues/new\?[^)\s\"]*?\btemplate=([\w.\-]+)"
)
ABSOLUTE = ("http://", "https://", "mailto:")


def link_targets(text: str) -> list[str]:
    """Link destinations in text, without the optional angle brackets."""
    return [match.group(1).strip("<>") for match in LINK.finditer(text)]


def pages(repo: Path) -> list[Path]:
    top_level = [repo / "README.md", repo / "COLLABORATION.md", repo / "AGENTS.md"]
    return top_level + sorted((repo / "docs").rglob("*.md"))


def issue_forms(repo: Path) -> list[Path]:
    return sorted(
        form for form in (repo / ISSUE_FORMS).glob("*.yml") if form.name != "config.yml"
    )


def slugs(text: str) -> set[str]:
    """GitHub-flavored anchor slugs for every ATX heading in text."""
    out = set()
    fenced = False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            continue
        m = HEADING.match(line)
        if not m:
            continue
        title = m.group(2).strip().rstrip("#").strip()
        title = title.replace("`", "")
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        out.add(slug)
    return out


def check(repo: Path) -> tuple[list[str], int]:
    """Return the problems found in repo and the README's line count."""
    problems: list[str] = []

    readme_lines = len((repo / "README.md").read_text().splitlines())
    if readme_lines > MAX_README_LINES:
        problems.append(
            f"README.md is {readme_lines} lines (max {MAX_README_LINES}). Move reference "
            f"material into docs/ and link to it — see issue #190."
        )

    cache: dict[Path, str] = {}

    def read(path: Path) -> str:
        if path not in cache:
            cache[path] = path.read_text()
        return cache[path]

    for doc in pages(repo):
        if not doc.exists():
            continue
        text = read(doc)
        rel = doc.relative_to(repo)
        for target in link_targets(text):
            if target.startswith(ABSOLUTE):
                continue
            path_part, _, anchor = target.partition("#")
            if not path_part:
                if anchor not in slugs(text):
                    problems.append(f"{rel}: no heading for anchor '#{anchor}'")
                continue
            resolved = (doc.parent / path_part).resolve()
            if not resolved.exists():
                problems.append(f"{rel}: link target does not exist: {target}")
            elif anchor and resolved.suffix == ".md" and anchor not in slugs(read(resolved)):
                problems.append(f"{rel}: no heading for anchor in {target}")
        form_names = {form.name for form in issue_forms(repo)}
        for match in ISSUE_FORM_LINK.finditer(text):
            if match.group(1) not in form_names:
                problems.append(f"{rel}: no issue form named {match.group(1)}")

    for form in issue_forms(repo):
        rel = form.relative_to(repo)
        for target in link_targets(read(form)):
            if not target.startswith(ABSOLUTE):
                problems.append(
                    f"{rel}: issue forms need absolute URLs, a relative link "
                    f"breaks on the new-issue page: {target}"
                )

    return problems, readme_lines


def main() -> int:
    problems, readme_lines = check(REPO)
    for problem in problems:
        print(f"[fail] {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"[ok] README.md {readme_lines}/{MAX_README_LINES} lines; all doc links resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
