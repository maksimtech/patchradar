#!/usr/bin/env python3
"""
PatchRadar — Automatic CalVer bump script
Usage: python3 scripts/bump_version.py [--fix]
"""

import re
import shutil
import subprocess
import sys
import urllib.parse
from datetime import date
from pathlib import Path

from calver import is_release
from console_encoding import enable_utf8_output

# Same reason as in release.py: the banner and every result line below print a
# character cp1252 does not have.
enable_utf8_output()

PYPROJECT = Path(__file__).parent.parent / "pyproject.toml"
INIT = Path(__file__).parent.parent / "src" / "patchradar" / "__init__.py"

def get_current_version() -> str:
    content = PYPROJECT.read_text(encoding="utf-8")
    match = re.search(r'^version = "(.+)"', content, re.MULTILINE)
    if not match:
        raise ValueError("Version not found in pyproject.toml")
    return match.group(1)

def as_numbers(version: str) -> tuple[int, ...]:
    """The version as PEP 440 orders it, so two forms can be compared.

    Padding matters: 2026.7 against 2026.9.6 is (2026, 7, 0) against
    (2026, 9, 6), which is how PEP 440 reads them and why the second is the
    larger one.
    """
    return tuple(int(part) for part in version.split("."))


def is_after(candidate: str, current: str) -> bool:
    left, right = as_numbers(candidate), as_numbers(current)
    width = max(len(left), len(right))
    return left + (0,) * (width - len(left)) > right + (0,) * (width - len(right))


# The one generation that also had the YYYY.MONTH.PATCH form: 2026.8.2 to 2026.9.6.
MONTH_GENERATION = 2026


def parse_version(version: str) -> tuple[int, int, int]:
    """(generation, count, fix).

    The generation is the year, shared with the other Radar. The count belongs
    to this one. The fix is a third segment for something urgent on top of a
    count that has already shipped — 2026.40.1 before 2026.41.

    Three segments are ambiguous in 2026 only. The form until September was
    YYYY.MONTH.PATCH, and 2026.9.6 is September's sixth release rather than fix
    six of baseline nine; the baseline is 40, so there a middle segment of twelve
    or less can only be a month. From 2027 the count starts at one and 2027.3.1 is
    a fix of 2027.3.
    """
    if not is_release(version):
        raise ValueError(f"Not a PatchRadar version (YEAR.N or YEAR.N.y): {version!r}")
    parts = version.split(".")
    if len(parts) == 2:
        return int(parts[0]), int(parts[1]), 0
    generation, middle, last = (int(part) for part in parts)
    if generation == MONTH_GENERATION and middle <= 12:
        return generation, last, 0
    return generation, middle, last


def bump_version(current: str, today: date, fix: bool = False) -> str:
    """The next version — YYYY.COUNT, or YYYY.COUNT.FIX with fix=True.

    A fix stays on the release it corrects, whatever the year: a fix of 2026.50
    made in January 2027 is 2026.50.1. It counts from one, because PEP 440 reads
    2026.40.0 and 2026.40 as one version.

    Otherwise a new year restarts the count at one, and within a year the number
    goes up until the result sorts after what is published: coming off the old
    scheme the month occupied the second segment, so 2026.7 is *lower* than
    2026.9.6. A clock behind the version is not a new year.

    `today` is a parameter so that no test depends on the day it runs.
    """
    year, count, _ = parse_version(current)

    if fix:
        generation, middle, *last = as_numbers(current)
        return f"{generation}.{middle}.{(last[0] if last else 0) + 1}"
    if today.year > year:
        return f"{today.year}.1"
    count += 1
    while not is_after(f"{year}.{count}", current):
        count += 1
    return f"{year}.{count}"

def update_pyproject(old: str, new: str) -> None:
    content = PYPROJECT.read_text(encoding="utf-8")
    updated = content.replace(f'version = "{old}"', f'version = "{new}"')
    PYPROJECT.write_text(updated, encoding="utf-8")
    print(f"✅ pyproject.toml: {old} → {new}")

def update_init(old: str, new: str) -> None:
    content = INIT.read_text(encoding="utf-8")
    updated = content.replace(f'__version__ = "{old}"', f'__version__ = "{new}"')
    INIT.write_text(updated, encoding="utf-8")
    print(f"✅ __init__.py: {old} → {new}")


LOCK = PYPROJECT.parent / "uv.lock"

# What the bump commit carries. uv.lock is there because pyproject.toml holds the
# version statically, so the lock records it as well: on 2026-10-17 the first bump
# since uv.lock arrived, 2026.47, moved the other two, and Quality refused it.
BUMPED_FILES = ["pyproject.toml", str(INIT.relative_to(PYPROJECT.parent)), "uv.lock"]


def update_lock(old: str, new: str, path: Path = LOCK) -> None:
    """The project's own entry in uv.lock, and nothing else: a dependency can
    carry the same number. A tree without a lock has nothing to move."""
    if not path.is_file():
        return
    with path.open(encoding="utf-8", newline="") as f:
        content = f.read()
    entry = re.compile(r'(name = "patchradar"\r?\nversion = ")' + re.escape(old) + '"')
    updated, count = entry.subn(lambda m: f'{m.group(1)}{new}"', content, count=1)
    if count:
        with path.open("w", encoding="utf-8", newline="") as f:
            f.write(updated)
        print(f"✅ uv.lock: {old} → {new}")


# What the gate runs. `sys.executable` rather than "python3": whoever releases is
# in a virtual environment, and that is the interpreter that has the suite.
SUITE_COMMAND = [sys.executable, "-m", "pytest", "-q"]


def check_suite(command: list | None = None, cwd=None) -> bool:
    """Whether the suite passes with the new version already written.

    True when it passes and true when there is nothing to run: a repository with no
    `tests/` is not held up by a suite it does not have. False only when a suite
    exists and fails.

    Called between writing the version and committing it. apkradar released 2026.42
    and 2026.43 with its README still naming the previous version, both times caught
    by CI on main after the tag had gone out — because a suite run before the bump
    cannot see what the bump breaks.
    """
    root = Path(cwd) if cwd else PYPROJECT.parent
    if not (root / "tests").is_dir():
        print("🧪 No tests/ directory — nothing to run")
        return True

    print("🧪 Suite, with the new version in place...")
    completed = subprocess.run(command or SUITE_COMMAND, cwd=root)
    return completed.returncode == 0


RELEASE_REPO = "maksimtech/patchradar"


def release_branch(version: str) -> str:
    return f"release/{version}"


def git_commit(version: str, files: list[str] | None = None, cwd: Path | None = None) -> None:
    """Commit the bump on release/<version>, not on main.

    Since 2026-10-12 main takes pull requests only, the owner's included: a cloud
    session had pushed straight to it with the owner's account and left it red, so
    the ruleset lost its bypass. The bump travels like any other change.
    """
    subprocess.run(["git", "switch", "-c", release_branch(version)], check=True, cwd=cwd)
    subprocess.run(["git", "add", *(files or BUMPED_FILES)], check=True, cwd=cwd)
    subprocess.run(["git", "commit", "-m", f"chore: bump version to {version}"], check=True, cwd=cwd)
    print(f"✅ Git commit on {release_branch(version)}: chore: bump version to {version}")


def _github_repo(url: str) -> str | None:
    """owner/name when the remote URL points at github.com, otherwise None.

    The host and the path are read apart and compared whole: a substring test lets
    any host that mentions github.com in its path or its own name through (CodeQL
    py/incomplete-url-substring-sanitization, alert #60).
    """
    url = url.strip()
    if "://" in url:
        parts = urllib.parse.urlsplit(url)
        host, path = parts.hostname or "", parts.path
    else:
        # scp-like syntax: [user@]host:path
        scp = re.fullmatch(r"(?:[^@/:]+@)?([^@/:]+):(.+)", url)
        if not scp:
            return None
        host, path = scp.group(1).lower(), scp.group(2)
    if host != "github.com":
        return None
    path = path.strip("/")
    return path.removesuffix(".git") or None


def _origin_is_github(cwd: Path | None) -> bool:
    url = subprocess.run(
        ["git", "remote", "get-url", "origin"], capture_output=True, text=True, encoding="utf-8", check=True,
        cwd=cwd,
    ).stdout
    repo = _github_repo(url)
    return repo is not None and repo.lower() == RELEASE_REPO.lower()


def git_push(version: str, cwd: Path | None = None) -> None:
    """Push release/<version> only, back to main, and open the pull request.

    The pull request is opened with auto-merge only when origin is this repository
    on GitHub and gh is there to ask; otherwise the next step is printed.
    """
    branch = release_branch(version)
    subprocess.run(["git", "push", "-u", "origin", branch], check=True, cwd=cwd)
    subprocess.run(["git", "switch", "main"], check=True, cwd=cwd)
    print(f"✅ Pushed {branch} (main is not touched)")
    if shutil.which("gh") and _origin_is_github(cwd):
        title = f"chore: bump version to {version}"
        url = subprocess.run(
            ["gh", "pr", "create", "--repo", RELEASE_REPO, "--base", "main", "--head", branch,
             "--title", title, "--body", f"Version bump for PatchRadar {version}, made by bump_version.py."],
            capture_output=True, text=True, encoding="utf-8", check=True, cwd=cwd,
        ).stdout.strip()
        subprocess.run(["gh", "pr", "merge", url, "--auto", "--squash", "--subject", title], check=True, cwd=cwd)
        print(f"🔀 {url} will be merged when its checks pass")
    else:
        print(f"ℹ️  Open a pull request from {branch} to main.")
    print("   Once it is merged: git pull, then python scripts/release.py")

def main(today: date | None = None) -> None:
    # --fix: a third segment on the count that already shipped, for something
    # urgent. Without it the count itself goes up, which is the ordinary case.
    fix = "--fix" in sys.argv
    current = get_current_version()
    new = bump_version(current, today or date.today(), fix=fix)

    print("\n🛡️  PatchRadar Version Bump")
    print(f"   Current: {current}")
    print(f"   New:     {new}")
    print()

    confirm = input("Proceed? [y/N] ").strip().lower()
    if confirm != "y":
        print("Aborted.")
        sys.exit(0)

    update_pyproject(current, new)
    update_init(current, new)
    update_lock(current, new)

    if not check_suite():
        print(
            f"\n❌ The suite fails with {new} in place. Nothing was committed:\n"
            f"   pyproject.toml, the package __init__ and uv.lock are left modified\n"
            f"   so you can see what broke. `git checkout` on them undoes the bump."
        )
        sys.exit(1)

    git_commit(new)

    push = input(f"Push {release_branch(new)} and open its pull request? [y/N] ").strip().lower()
    if push == "y":
        git_push(new)
    else:
        print(f"   Left on {release_branch(new)}: push it and open a pull request to main when ready.")

    print(f"\n✅ Done! Version bumped to {new}")

if __name__ == "__main__":
    main()
