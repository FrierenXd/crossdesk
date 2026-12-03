#!/usr/bin/env python3
"""Generate per-release changelogs for in-app version.json and GitHub Releases."""

import argparse
import json
import re
import subprocess
from pathlib import Path


def run_git(args):
    proc = subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def find_previous_tag(release_tag):
    tag = run_git([
        "describe",
        "--tags",
        "--abbrev=0",
        "--match",
        "v*",
        "--exclude",
        release_tag,
        "HEAD",
    ])
    if tag and tag != release_tag:
        return tag
    tags = run_git(["tag", "--list", "v*", "--sort=-creatordate"]).splitlines()
    for candidate in tags:
        candidate = candidate.strip()
        if candidate and candidate != release_tag:
            return candidate
    return ""


def release_notes_json_changed(prev_tag, notes_json_path):
    if not prev_tag:
        return True
    proc = subprocess.run(
        ["git", "diff", "--quiet", prev_tag, "HEAD", "--", str(notes_json_path)],
        check=False,
    )
    return proc.returncode == 1


def collect_commits(prev_tag):
    rev_range = f"{prev_tag}..HEAD" if prev_tag else "HEAD"
    cmd = ["log", "--no-merges", "--pretty=format:%h%x09%s"]
    if not prev_tag:
        cmd += ["-n", "10"]
    cmd.append(rev_range)
    raw = run_git(cmd)
    commits = []
    for line in raw.splitlines():
        if "\t" not in line:
            continue
        sha, subject = line.split("\t", 1)
        subject = re.sub(r"\s*\[skip ci\]\s*", " ", subject, flags=re.IGNORECASE).strip()
        if not subject:
            continue
        commits.append((sha.strip(), subject))
    return commits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--notes-json", type=Path, required=True)
    parser.add_argument("--app-output", type=Path, required=True)
    parser.add_argument("--github-output", type=Path, required=True)
    args = parser.parse_args()

    curated = {}
    if args.notes_json.exists():
        curated = json.loads(args.notes_json.read_text(encoding="utf-8"))

    prev_tag = find_previous_tag(args.tag)
    curated_updated = release_notes_json_changed(prev_tag, args.notes_json)
    commits = collect_commits(prev_tag)

    zh_lines = [s.strip() for s in curated.get("zh-CN", []) if str(s).strip()]
    en_lines = [s.strip() for s in curated.get("en-US", []) if str(s).strip()]

    app_sections = []
    if curated_updated and zh_lines:
        app_sections.append("## 更新内容\n\n" + "\n".join(f"- {line}" for line in zh_lines))
        if commits:
            title = f"## 本次提交 ({prev_tag} → {args.tag})" if prev_tag else "## 本次提交"
            app_sections.append(
                title + "\n\n" + "\n".join(f"- {subj} (`{sha}`)" for sha, subj in commits)
            )
    elif commits:
        title = f"## 更新内容 ({prev_tag} → {args.tag})" if prev_tag else "## 更新内容"
        app_sections.append(
            title + "\n\n" + "\n".join(f"- {subj} (`{sha}`)" for sha, subj in commits)
        )
    elif zh_lines:
        app_sections.append("## 更新内容\n\n" + "\n".join(f"- {line}" for line in zh_lines))
    else:
        app_sections.append(f"## 更新内容\n\n- 发布版本 {args.tag}")

    app_md = "\n\n".join(app_sections).strip() + "\n"

    github_sections = [app_md.strip()]
    if curated_updated and en_lines:
        github_sections.append("## What's new\n\n" + "\n".join(f"- {line}" for line in en_lines))
    github_sections.append(
        "## Corresponding source\n\n"
        f"Source for these binaries: [{args.tag}](https://github.com/{args.repo}/tree/{args.sha})."
    )
    github_sections.append(
        "## Linux packages\n\n"
        f"- Ubuntu / Debian (amd64): crossdesk-linux-amd64-{args.tag}.deb\n"
        f"- Ubuntu / Debian Virtual Desktop (amd64): crossdesk-virtual-desktop-xfce-linux-amd64-{args.tag}.deb\n"
        f"- CentOS Stream 9 / RHEL 9 / Rocky 9 / Alma 9 (amd64): crossdesk-linux-amd64-{args.tag}.el9.rpm"
    )
    github_md = "\n\n".join(github_sections).strip() + "\n"

    args.app_output.write_text(app_md, encoding="utf-8")
    args.github_output.write_text(github_md, encoding="utf-8")
    print(f"Generated release notes for {args.tag} (prev={prev_tag or 'none'}, curated_updated={curated_updated}, commits={len(commits)})")


if __name__ == "__main__":
    main()
