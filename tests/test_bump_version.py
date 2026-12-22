"""The release tool, which had no test and would have refused to run.

`scripts/bump_version.py` is step three of RELEASING.md. It parsed YYYY.M.PATCH
and raised `ValueError: Invalid CalVer format` on anything else, so the day the
month left the version the documented release path would have stopped — not
with a wrong number, but with no number at all, on the one script nobody runs
except at release time.

Rewritten for the scheme the five Radar now share: the year is the generation
and the count belongs to this Radar. The part worth testing is not the
arithmetic but the refusal: coming off the old scheme, the month sat in the
second segment, so 2026.7 sorts *below* 2026.9.6 and publishing it would be a
downgrade PyPI never lets anyone take back.
"""

from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import bump_version as bump  # noqa: E402
import calver  # noqa: E402


class TestOrdering:
    """`is_after` has to read two versions the way PEP 440 does."""

    def test_a_shorter_version_is_padded_not_truncated(self):
        assert not bump.is_after("2026.7", "2026.9.6")
        assert bump.is_after("2026.10", "2026.9.6")

    def test_equal_versions_are_not_after_each_other(self):
        assert not bump.is_after("2026.10", "2026.10")

    def test_leading_zeros_do_not_change_the_order(self):
        assert not bump.is_after("2026.09.4", "2026.9.4")
        assert bump.is_after("2026.10", "2026.09.4")


class TestParsing:
    def test_the_generation_form(self):
        assert bump.parse_version("2026.40") == (2026, 40, 0)

    def test_a_fix_on_top_of_a_baseline(self):
        assert bump.parse_version("2026.40.1") == (2026, 40, 1)

    def test_the_legacy_form_keeps_its_count(self):
        """YYYY.M.PATCH: the patch was the count, the month is dropped."""
        assert bump.parse_version("2026.9.33") == (2026, 33, 0)

    def test_three_segments_are_told_apart_by_the_middle_one(self):
        """The ambiguity that lasts one more cycle. 2026.9.6 is September's
        sixth release; 2026.40.6 is fix six of baseline forty. The baseline is
        forty, so a middle segment of twelve or less can only be a month."""
        assert bump.parse_version("2026.12.3") == (2026, 3, 0)
        assert bump.parse_version("2026.13.3") == (2026, 13, 3)

    def test_the_month_is_only_in_2026(self):
        """The old form was dropped in September 2026. In 2027 the count starts at
        one, so 2027.3.1 is a fix of the third release, not March's first."""
        assert bump.parse_version("2027.1") == (2027, 1, 0)
        assert bump.parse_version("2027.3.1") == (2027, 3, 1)
        assert bump.parse_version("2027.12.2") == (2027, 12, 2)

    @pytest.mark.parametrize("text", ["2026", "2027.01", "2027.3.01", "2027.3.0", "v2027.1", "2027.1.1.1"])
    def test_something_that_is_not_a_version_says_so(self, text):
        with pytest.raises(ValueError):
            bump.parse_version(text)


# The day is handed to bump_version, never read from the clock: with the real one,
# six of these tests would have gone red on 2027-01-01 with the code unchanged.
LAST_DAY = date(2026, 12, 31)
FIRST_DAY = date(2027, 1, 1)
PATCH_TUESDAY = date(2027, 1, 12)
DAYS = [LAST_DAY, FIRST_DAY, PATCH_TUESDAY]


class TestBumping:
    @pytest.mark.parametrize(
        ("today", "expected"),
        [(LAST_DAY, "2026.51"), (FIRST_DAY, "2027.1"), (PATCH_TUESDAY, "2027.1")],
    )
    def test_the_count_restarts_with_the_year(self, today, expected):
        assert bump.bump_version("2026.50", today) == expected

    @pytest.mark.parametrize(
        ("current", "expected"),
        [("2027.1", "2027.2"), ("2027.9", "2027.10"), ("2027.12", "2027.13"),
         ("2027.3.1", "2027.4"), ("2027.12.1", "2027.13")],
    )
    @pytest.mark.parametrize("today", [FIRST_DAY, PATCH_TUESDAY])
    def test_the_count_goes_up_within_a_generation(self, current, today, expected):
        assert bump.bump_version(current, today) == expected

    def test_coming_off_the_old_scheme_never_goes_backwards(self):
        """The case that made this rewrite necessary. 2026.9.6 would have
        become 2026.7, which is lower than where it started."""
        assert bump.bump_version("2026.9.6", LAST_DAY) == "2026.10"
        assert bump.bump_version("2026.9.33", LAST_DAY) == "2026.34"

    @pytest.mark.parametrize(
        "current", ["2026.8.34", "2026.9.1", "2026.9.10", "2026.40", "2026.40.9", "2026.50", "2027.1", "2027.3.1"]
    )
    @pytest.mark.parametrize("fix", [True, False])
    @pytest.mark.parametrize("today", DAYS)
    def test_whatever_it_is_handed_the_answer_is_a_version_that_sorts_after_it(self, current, today, fix):
        """On every day, a clock behind the version included: 2027.1 on a machine
        still in 2026 must not give 2026.1."""
        new = bump.bump_version(current, today, fix=fix)
        assert calver.is_release(new)
        assert bump.is_after(new, current)


class TestFixes:
    """The third segment: something urgent on a count that already shipped."""

    @pytest.mark.parametrize("today", DAYS)
    @pytest.mark.parametrize(
        ("current", "expected"),
        [("2026.50", "2026.50.1"), ("2026.50.1", "2026.50.2"), ("2026.40.9", "2026.40.10"),
         ("2027.1", "2027.1.1"), ("2027.3", "2027.3.1"), ("2027.3.1", "2027.3.2"), ("2027.12.1", "2027.12.2")],
    )
    def test_a_fix_stays_on_the_release_it_corrects(self, current, today, expected):
        """Whatever the year: a fix of 2026.50 made in January 2027 is 2026.50.1. It
        holds the correction and nothing else, so it is not the first of 2027."""
        assert bump.bump_version(current, today, fix=True) == expected

    def test_an_ordinary_release_leaves_the_fixes_behind(self):
        """2026.40.2 is followed by 2026.41, not by 2026.41.2."""
        assert bump.bump_version("2026.40.2", LAST_DAY) == "2026.41"


class TestTheSuiteGate:
    """The suite has to run with the new version in place, before the commit.

    `bump_version.py` writes the version first, so a suite run before a release
    cannot see what the bump breaks. apkradar met this twice in two days — its
    README states the version its examples were captured with, and the test that
    holds that failed in CI, on main, with the tag already pushed. patchradar has
    the same shape of test and the same gap.

    Before the commit on purpose: a refusal then leaves the two version files
    modified and nothing else touched, and `git checkout` undoes it. A gate after
    the commit would have to undo one.
    """

    def test_a_failing_suite_is_refused(self, tmp_path):
        # A tests/ directory, or the gate returns early on having nothing to run —
        # which is what the third case below is about.
        (tmp_path / "tests").mkdir()
        failed = tmp_path / "ran"
        result = bump.check_suite(
            command=[sys.executable, "-c",
                     f"open(r'{failed}', 'w').write('x'); raise SystemExit(1)"],
            cwd=tmp_path,
        )

        assert result is False
        assert failed.is_file(), "it reported without running anything"

    def test_a_passing_suite_is_accepted(self, tmp_path):
        (tmp_path / "tests").mkdir()

        assert bump.check_suite(
            command=[sys.executable, "-c", "raise SystemExit(0)"], cwd=tmp_path,
        ) is True

    def test_a_tree_with_no_tests_is_not_held_up(self, tmp_path):
        """Nothing to run is not a failure — and `tests/` is absent here."""
        assert bump.check_suite(cwd=tmp_path) is True

    def _driven(self, monkeypatch, suite_passes: bool) -> list:
        """`main()` with everything that touches the world replaced, so what is
        asserted is the order of its decisions and nothing else."""
        calls: list[str] = []

        def answer(prompt: str) -> str:
            # Keyed on the question, not on call order: "Proceed?" has to be yes or
            # nothing below it runs, and "Push to remote?" has to be no or this test
            # pushes for real.
            if "Proceed" in prompt:
                return "y"
            if "Push" in prompt:
                return "n"
            raise AssertionError(f"main() asked something unexpected: {prompt!r}")

        monkeypatch.setattr("builtins.input", answer)
        monkeypatch.setattr(bump, "git_push", lambda *a: calls.append("push"))
        monkeypatch.setattr(bump, "get_current_version", lambda: "2026.43")
        monkeypatch.setattr(bump, "update_pyproject", lambda *a: calls.append("pyproject"))
        monkeypatch.setattr(bump, "update_init", lambda *a: calls.append("init"))
        monkeypatch.setattr(bump, "update_lock", lambda *a: calls.append("lock"))
        monkeypatch.setattr(bump, "git_commit", lambda *a: calls.append("commit"))
        monkeypatch.setattr(bump, "check_suite", lambda *a, **k: suite_passes)
        monkeypatch.setattr(sys, "argv", ["bump_version.py"])
        return calls

    def test_main_writes_the_version_and_then_refuses_to_commit(self, monkeypatch):
        """The case the gate exists for, and the one the tests above could not see:
        they exercise `check_suite` in isolation, so removing the call from `main`
        left all of them green. This is what notices.
        """
        calls = self._driven(monkeypatch, suite_passes=False)

        with pytest.raises(SystemExit) as exit_code:
            bump.main(LAST_DAY)

        assert exit_code.value.code == 1
        assert "commit" not in calls, "it committed a version its suite refuses"
        assert calls == ["pyproject", "init", "lock"], (
            "the version has to be written before the suite runs, or the suite "
            "cannot see what the bump breaks"
        )

    def test_main_commits_when_the_suite_passes(self, monkeypatch):
        calls = self._driven(monkeypatch, suite_passes=True)

        bump.main(LAST_DAY)

        assert calls == ["pyproject", "init", "lock", "commit"]

    def test_the_default_command_is_this_project_suite(self):
        """Read off the module rather than written here, so renaming it fails."""
        assert bump.SUITE_COMMAND[:2] == [sys.executable, "-m"]
        assert "pytest" in bump.SUITE_COMMAND


class TestLock:
    """pyproject.toml holds the version statically, so uv.lock records it too.

    The bump moved pyproject.toml and __init__.py and left the lock behind: on
    2026-10-17 the first bump since uv.lock arrived, 2026.47, was refused by
    Quality with "The lockfile at `uv.lock` needs to be updated".
    """

    LOCK = (
        'version = 1\n'
        '[[package]]\nname = "other"\nversion = "2026.46"\n\n'
        '[[package]]\nname = "patchradar"\nversion = "2026.46"\nsource = { editable = "." }\n'
    )

    def test_the_project_s_own_entry_moves(self, tmp_path):
        lock = tmp_path / "uv.lock"
        lock.write_text(self.LOCK, encoding="utf-8", newline="\n")

        bump.update_lock("2026.46", "2026.47", lock)

        text = lock.read_text(encoding="utf-8")
        assert 'name = "patchradar"\nversion = "2026.47"' in text
        assert 'name = "other"\nversion = "2026.46"' in text, "a dependency on the same number moved"

    def test_without_a_lock_there_is_nothing_to_move(self, tmp_path):
        bump.update_lock("2026.46", "2026.47", tmp_path / "uv.lock")

        assert not (tmp_path / "uv.lock").exists()

    def test_the_lock_is_committed_with_the_bump(self):
        assert "uv.lock" in bump.BUMPED_FILES

    def test_the_lock_carries_the_version_pyproject_states(self):
        """Here as well as in Quality, so the gate in bump_version.py, which runs
        the suite after writing the version, refuses a bump that leaves it behind."""
        root = Path(__file__).resolve().parents[1]
        lock = (root / "uv.lock").read_text(encoding="utf-8").replace("\r\n", "\n")

        assert f'name = "patchradar"\nversion = "{bump.get_current_version()}"' in lock

