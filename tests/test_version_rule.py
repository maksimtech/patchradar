"""One rule for what a version is, held in every place that has an opinion on it.

2027.1 is the first version with one digit after 2026.50, and three places checked
a version with a pattern loose enough to let through 2027.01, 2027.3.01 and
2027.3.0. PEP 440 reads those as 2027.1, 2027.3.1 and 2027.3: the git tag and the
image would have carried a name PyPI does not have.

The same table goes through `scripts/calver.py` and through the workflows' own
steps, which are run by bash as they are written in the file.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import bump_version as bump  # noqa: E402
import calver  # noqa: E402

VALID = [
    "2027.1", "2027.3", "2027.10", "2027.3.1", "2027.3.2", "2027.12.1", "2027.3.10",
    "2026.50", "2026.50.1", "2026.40", "2026.9.6", "2026.8.34",
]
REFUSED = [
    "2027.01", "2027.3.01", "2027.3.0", "2027.0", "2027.0.1",
    "2027", "2027.", "2027.1.", ".2027.1", "2027.1.1.1", "27.1", "02027.1",
    "2027.1rc1", "2027.1-1", "2027.1+x", "2027,1", " 2027.1", "2027.1 ", "2027.1\n",
    "2027.1\nVERSION=latest", "latest", "", "2027.1'; id; '", "2027.\u0661",
]
# docker.yml and publish.yml take one v off the front of a tag before they check it.
# The version in pyproject.toml and the git tag sbom.yml reads never have one.
REFUSED_TAGS = ["vv2027.1", "V2027.1", "v", "v2027.01", "v2027.3.01", "v2027.3.0"]


def _bash() -> str:
    """The bash the script is written for: the one on PATH, and Git's on Windows.

    On Windows `bash` is also WSL's launcher in System32, which drops the
    backslashes of the Windows path it is handed. Git for Windows ships a bash
    next to git.
    """
    found = shutil.which("bash")
    if os.name != "nt":
        return found or "bash"
    system32 = Path(os.environ.get("SYSTEMROOT", "C:/Windows")) / "System32"
    if found and Path(found).parent != system32:
        return found
    git = shutil.which("git")
    bundled = Path(git).resolve().parent.parent / "bin" / "bash.exe" if git else None
    return str(bundled) if bundled and bundled.is_file() else (found or "bash")


BASH = _bash()


def _step(workflow: str, name: str) -> dict:
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8"))["jobs"]
    [step] = [s for job in jobs.values() for s in job["steps"] if s.get("name") == name]
    return step


def _run_step(workflow: str, tag: str, tmp_path: Path) -> tuple[int, str]:
    """(exit code, what the step wrote for the steps after it)."""
    name, variable, output = {
        "docker.yml": ("Extract version", "RAW", "GITHUB_OUTPUT"),
        "publish.yml": ("Extract version", "RAW", "GITHUB_OUTPUT"),
        "sbom.yml": ("Check the tag", "TAG", "GITHUB_ENV"),
    }[workflow]
    written = tmp_path / "written"
    written.touch()
    env = {**os.environ, variable: tag, output: written.as_posix(), "RUNNER_TEMP": tmp_path.as_posix()}
    done = subprocess.run(
        [BASH, "-eo", "pipefail", "-c", _step(workflow, name)["run"].replace("\r\n", "\n")],
        env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
    )
    return done.returncode, written.read_text(encoding="utf-8")


WORKFLOWS = ["docker.yml", "publish.yml", "sbom.yml"]


@pytest.mark.parametrize("version", VALID)
def test_python_accepts(version):
    assert calver.is_release(version)


@pytest.mark.parametrize("version", [*REFUSED, *REFUSED_TAGS])
def test_python_refuses(version):
    assert not calver.is_release(version)


@pytest.mark.parametrize("workflow", WORKFLOWS)
@pytest.mark.parametrize("version", VALID)
def test_the_workflow_accepts(workflow, version, tmp_path):
    code, written = _run_step(workflow, version, tmp_path)
    assert code == 0
    assert f"VERSION={version}\n" in written


@pytest.mark.parametrize("workflow", ["docker.yml", "publish.yml"])
@pytest.mark.parametrize("version", VALID)
def test_the_workflow_takes_the_v_off(workflow, version, tmp_path):
    assert _run_step(workflow, f"v{version}", tmp_path) == (0, f"VERSION={version}\n")


@pytest.mark.parametrize("workflow", WORKFLOWS)
@pytest.mark.parametrize("tag", REFUSED + REFUSED_TAGS)
def test_the_workflow_refuses_and_writes_nothing(workflow, tag, tmp_path):
    code, written = _run_step(workflow, tag, tmp_path)
    assert (code != 0, written) == (True, "")


def test_every_workflow_spells_the_rule_as_python_does():
    for workflow in WORKFLOWS:
        text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        assert text.count(f"=~ {calver.RELEASE_TAG} ]]") == 1, workflow


def test_every_version_already_published_is_still_valid():
    """The CHANGELOG has a section for each. Renaming one is not possible, so a rule
    that refuses it would make its image impossible to rebuild."""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    published = [name for name in re.findall(r"^## \[([^\]]+)\]", text, re.M) if name != "Unreleased"]
    assert {"2026.50", "2026.40", "2026.9.6", "2026.8.2"} <= set(published)
    assert [name for name in published if not calver.is_release(name)] == []
    for name in published:
        assert bump.parse_version(name)[0] == 2026


def test_the_order_is_by_number_across_the_turn_of_the_year():
    ordered = ["2026.9.6", "2026.50", "2026.50.1", "2027.1", "2027.3", "2027.3.1", "2027.3.2", "2027.4", "2027.10"]
    for lower, higher in zip(ordered, ordered[1:], strict=False):
        assert bump.is_after(higher, lower), f"{higher} does not sort after {lower}"
        assert not bump.is_after(lower, higher)


@pytest.mark.parametrize(("version", "refused"), [("2027.1", False), ("2027.3.1", False), ("2027.01", True)])
def test_release_py_refuses_before_it_asks_anything(version, refused, tmp_path):
    """release.py makes the tag from the number in pyproject.toml. The script is run,
    on a tree of its own, and answered no where it asks whether to go on."""
    (tmp_path / "scripts").mkdir()
    for name in ("release.py", "calver.py", "console_encoding.py"):
        (tmp_path / "scripts" / name).write_bytes((ROOT / "scripts" / name).read_bytes())
    (tmp_path / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n', encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(f"## [{version}]\n\n- Something.\n", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(tmp_path / "scripts" / "release.py")], input="n\n",
        capture_output=True, text=True, encoding="utf-8", cwd=tmp_path, timeout=60,
    )
    assert ("Not a PatchRadar version" in done.stderr, "Aborted." in done.stdout) == (refused, not refused)
    assert done.returncode == int(refused)
