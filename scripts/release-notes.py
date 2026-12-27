#!/usr/bin/env python3
"""Validate CHANGELOG.md and extract GitHub Release notes for a vX.Y.Z tag."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
HEADING_RE = re.compile(r"^##(?:[ \t]+(.*?))?[ \t]*$")
FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)


def parse_changelog(text: str) -> tuple[dict[str, str], list[str]]:
    """Return (sections_by_tag, errors) parsed from CHANGELOG.md."""
    sections: dict[str, str] = {}
    errors: list[str] = []

    current_key: str | None = None
    current_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    fence_start_line = 0

    def flush() -> None:
        if current_key is None:
            return
        body = "\n".join(current_lines).strip()
        sections[current_key] = body

    for lineno, line in enumerate(text.splitlines(), 1):
        fence = FENCE_RE.match(line)
        if fence:
            marker = fence.group(1)
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                fence_start_line = lineno
            elif marker[0] == fence_char and len(marker) >= fence_len and line.strip() == marker:
                fence_char = None
                fence_len = 0
                fence_start_line = 0
            if current_key is not None:
                current_lines.append(line)
            continue

        if fence_char is None:
            heading = HEADING_RE.match(line)
            if heading:
                flush()
                current_lines = []
                raw = (heading.group(1) or "").strip()
                if not raw:
                    errors.append(f"line {lineno}: empty release heading '##' (expected '## vX.Y.Z')")
                    current_key = None
                    continue
                token = raw.split()[0]
                if token.lower() == "unreleased":
                    current_key = None
                    continue
                if not SEMVER_TAG_RE.match(token):
                    errors.append(
                        f"line {lineno}: invalid release heading '## {raw}' (expected '## vX.Y.Z')"
                    )
                    current_key = None
                    continue
                if token in sections:
                    errors.append(f"line {lineno}: duplicate release section for {token}")
                    current_key = None
                    continue
                current_key = token
                continue

        if current_key is not None:
            current_lines.append(line)

    if fence_char is not None:
        errors.append(f"line {fence_start_line}: unclosed code fence")

    flush()

    for tag, body in sections.items():
        meaningful = HTML_COMMENT_RE.sub("", body).strip()
        if not meaningful:
            errors.append(f"release section {tag} is empty")

    if not sections:
        errors.append("no '## vX.Y.Z' release sections found")

    return sections, errors


def detect_prev_tag(tag: str, git_dir: Path) -> str | None:
    """Find the closest preceding stable v* tag in git history."""
    ref_check = subprocess.run(
        ["git", "-C", str(git_dir), "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    target = f"refs/tags/{tag}^" if ref_check.returncode == 0 else "HEAD"
    res = subprocess.run(
        [
            "git",
            "-C",
            str(git_dir),
            "describe",
            "--tags",
            "--abbrev=0",
            "--match",
            "v[0-9]*",
            "--exclude",
            "*-*",
            target,
        ],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    prev = res.stdout.strip()
    if not prev or prev == tag:
        return None
    return prev


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate CHANGELOG.md and extract release notes.")
    parser.add_argument(
        "--changelog",
        type=Path,
        default=ROOT / "CHANGELOG.md",
        help="Path to CHANGELOG.md (default: repo root CHANGELOG.md)",
    )
    parser.add_argument("--tag", help="Release tag to extract/verify (e.g. v1.1.2)")
    parser.add_argument("--repo", help="GitHub owner/repo for Full Changelog compare link")
    parser.add_argument("--prev-tag", help="Explicit previous tag override (empty string disables link)")
    parser.add_argument("--out", type=Path, help="Write extracted notes to this file instead of stdout")
    parser.add_argument("--check", action="store_true", help="Validate CHANGELOG.md structure")
    args = parser.parse_args()

    if not args.check and not args.tag:
        parser.error("at least one of --check or --tag is required")

    if not args.changelog.is_file():
        print(f"error: changelog not found: {args.changelog}", file=sys.stderr)
        return 1

    text = args.changelog.read_text(encoding="utf-8")
    sections, errors = parse_changelog(text)

    if errors:
        for err in errors:
            print(f"error: {args.changelog}: {err}", file=sys.stderr)
        return 1

    if not args.tag:
        return 0

    if not SEMVER_TAG_RE.match(args.tag):
        print(f"error: invalid tag format '{args.tag}' (expected vX.Y.Z)", file=sys.stderr)
        return 1

    if args.tag not in sections:
        print(f"error: {args.changelog}: missing section '## {args.tag}'", file=sys.stderr)
        return 1

    body = sections[args.tag]

    if args.repo:
        if not REPO_RE.match(args.repo):
            print(f"error: invalid --repo value '{args.repo}'", file=sys.stderr)
            return 1
        if "**Full Changelog**:" not in body:
            if args.prev_tag is not None:
                prev_tag = args.prev_tag.strip() or None
            else:
                prev_tag = detect_prev_tag(args.tag, args.changelog.resolve().parent)
            if prev_tag:
                body = (
                    f"{body}\n\n"
                    f"**Full Changelog**: https://github.com/{args.repo}/compare/{prev_tag}...{args.tag}"
                )

    rendered = body + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    elif not args.check or args.repo:
        sys.stdout.write(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
