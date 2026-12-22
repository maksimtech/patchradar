# Release Process

## Versioning

PatchRadar uses **CalVer, Apple style**: `YYYY.count[.fix]`.

```
2026.40      generation 2026, fortieth count
2026.41      the count moves because the code moved
2026.40.1    an out-of-band fix to what is already out
```

`YYYY` is the **generation**, shared by the five Radar: within one generation the
five speak of the same year. The count belongs to each of them and moves when its
own code moves.

The count starts again at one with the year, so what follows `2026.50` may be
`2027.1`. It is a counter: neither a month nor a week, and with no leading zero.
`2027.01`, `2027.3.01` and `2027.3.0` are refused, because PEP 440 reads them as
`2027.1`, `2027.3.1` and `2027.3` and the tag would not match PyPI. The rule is
`scripts/calver.py`, and the workflows are held to it.

### The third segment

It is not "the small release". It is **out of band and single-purpose**.

The model is iOS 11.2.6, February 2018: the Telugu character crashed any app that
received it, and eleven days after 11.2.5 Apple shipped a version containing that
fix and nothing else.

A fix keeps the number of the release it corrects even when the year has turned:
a fix of `2026.50` made in January 2027 is `2026.50.1`, not `2027.1`.

If a release carries even one thing that is not that urgency, then it is a count
and not a fix. Using the third segment for "the minor things" empties it of
meaning — which is exactly the drift the five Radar came out of on 2026-09-26,
when they found themselves at `.32`, `.12`, `.11`, `.6` and `.3` of the same
generation with that number no longer saying anything at all.

Carrying a feature and some fixes in the same count is normal and intended:
`2026.41` brings the CISA KEV source together with four resolved defects.

## The CHANGELOG is written by hand

`CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and is **written by hand**. git-cliff was used in the past and is not any more:
notes generated from commit messages say what changed and never why, which is the
only thing a reader is looking for.

`scripts/release.py` looks for the `## [<version>]` section and **fails before
touching anything** if it does not find it. So the entry goes in before the bump,
under a heading matching the version about to ship.

## Before releasing

- [ ] `pytest -q` — all green
- [ ] `ruff check src tests benchmarks` — clean
- [ ] `mypy src/patchradar` — clean
- [ ] `CHANGELOG.md` has the section for the version about to ship
- [ ] the tag does not exist yet: `git ls-remote --tags origin | grep <version>`
- [ ] no open critical or high security advisory
- [ ] tried on Windows and on Linux

## Releasing

`main` takes pull requests only, the owner's included (since 2026-10-12, after a
cloud session pushed straight to it with the owner's account), so the version bump
travels like any other change.

```bash
# 1. Version bump (interactive: it asks for confirmation)
python scripts/bump_version.py          # the count goes up
python scripts/bump_version.py --fix    # or the third segment

# 2. Once its pull request is merged
git pull
python scripts/release.py               # interactive: it asks for confirmation
```

`bump_version.py` writes the version, runs the suite, commits the bump on
`release/<version>` and, if asked, pushes that branch and opens its pull request
with auto-merge (when `gh` is installed and `origin` is this repository on GitHub).

`release.py` does, in this order:

1. checks that the local `main` is clean and is `main` as the remote has it — not
   ahead, not behind — and never pushes `main`
2. makes the tag `<version>` on that commit, annotated and **signed with your
   key** (`git tag --sign`), checks it with `git verify-tag`, and pushes the tag
   alone. If the tag cannot be signed or does not verify, it stops: nothing is
   pushed and no unsigned tag is left behind. An existing tag is never moved.
3. `gh release create <version> --verify-tag --latest`, with the notes taken from
   the CHANGELOG. `--verify-tag` makes `gh` use the tag pushed in step 2 and
   refuse to make one of its own: a tag made on GitHub is lightweight and
   unsigned, which is what 2026.40 to 2026.49 are (#117)
4. it stops: **`publish.yml` starts on its own** on `release: published` and
   publishes to PyPI with trusted publishing — no token to hand over

The tag keeps the bare CalVer name (`2026.50`, no `v`): the `pypi` environment
accepts deployments from tags matching `20*` only.

Step 4 is **irreversible**: a version on PyPI cannot be withdrawn, only marked
*yanked*. It is worth reading the CHANGELOG once more before confirming.

## Branches

`main` is the only permanent branch and is always releasable; every change reaches
it through a pull request, the release bump included. Longer or riskier work sits on short-lived branches (`feat/…`,
`fix/…`) until it is ready — that is how `feature/version-gap` stayed out of
2026.41, because it had the code and not yet a face.

There is no `develop` branch. Earlier versions of this document described one,
along with a `YYYY.MM.PATCH` versioning scheme the project has abandoned: both
were stuck at before 2026-09-26.

## Rules

- A release contains a set of changes that makes sense told together.
- No patching over: understand the defect before releasing, not after.
- The CHANGELOG is written for whoever reads it in six months, not for whoever
  has just written the code.
