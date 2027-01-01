# Changelog

All notable changes to PatchRadar are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses **CalVer, Apple style**: `YYYY.count[.fix]`, not SemVer.
`YYYY` is the generation, shared by the five Radar; the count belongs to each of
them and moves when its code moves; the third segment is for something urgent on
what has already shipped, and for nothing else. See `RELEASING.md`.

---

## [Unreleased]

### Added

- **A CVE NVD has not analysed yet is judged on the record of the CNA that published it.** Until
  NVD adds its `configurations`, which takes weeks for most CVEs, every CVE found for an entry with
  a version and a CPE was "not evaluable". The CNA, often the vendor itself (Apache for Tomcat, Red
  Hat for its products), has already said which versions it affects, in the CVE JSON 5 record
  CVE.org serves. For those CVEs, and only for an entry that can be judged, the scan now asks
  `cveawg.mitre.org/api/cve/<id>` — one request per CVE, paced like a keyless client at NVD, with
  nothing but the id — and `affected.judge_cna` reads the statement cautiously: an entry is the
  watched product's by its `cpes` (2.3 or 2.2 form) or, without them, by a vendor and product
  name that reduce to the CPE's ("Apache Tomcat" is `tomcat`, "Apache Tomcat Native" is not);
  "affected" when an `affected` range contains the version, "fixed in X" only with `lessThan: X`;
  "not affected" only where the vendor says so for that version; everything else, a product named
  otherwise included, stays "not evaluable". A pre-release bound (`9.0.0.M1`) stands for its
  release when the installed version is one. Once NVD has analysed the CVE, NVD's verdict stands,
  and the reason always says when the verdict is the CNA's. CVE.org is a new host in
  `docs/nis2-compliance.md`, and a scan that cannot reach it says so and leaves those CVEs not
  evaluable (`tests/test_affected_cna.py`, `tests/test_cve_org.py`, recordings of CVE-2025-24813
  and CVE-2024-3094).

### Fixed

- **Version numbers survive the turn of the year.** `2027.1` follows `2026.50`, and a fix of `2026.50`
  made in 2027 is `2026.50.1`. One rule, `scripts/calver.py`, now refuses `2027.01`, `2027.3.01` and
  `2027.3.0`, which PyPI would have published under another number than the tag.
- **Renovate moves the Scout binary's commit and tag with docker/scout-action, in the same pull
  request.** The github-actions manager updates only the `uses: docker/scout-action@<sha> # vX.Y.Z`
  line; the commit and tag that `.github/scripts/fetch_scout_binary.sh` is called with, one step
  before it in `docker-scout.yml` and `docker.yml`, would have stayed behind, and
  `tests/test_scout_binary.py` would have failed the Actions pull request, as it did in the other
  Radar on 2026-12-10 (maksimtech/mailradar#229, 1.29.0 to 1.30.0). A regex manager in
  `.github/renovate.json` reads the call as the same dependency, from the same GitHub tags, and a
  rule puts it in the "GitHub Actions" group (`tests/test_renovate_config.py`), as in mailradar
  (maksimtech/mailradar#231) and cookieradar (maksimtech/cookieradar#159).
- **Mozilla's CNA records clear the versions they say are fixed (#171).** Mozilla writes one
  `unaffected` span per branch, from the fix to the end of the branch (`115.45` up to `115.*`), and
  starts the current branch at a bare major (`160`). Neither could be ordered: `160` against
  `161.0.1` counted as another version scheme, and `115.*` was not a version at all, so every such
  record left Firefox and Thunderbird "not evaluable". A bound ending in `*` is now the whole branch,
  as the CVE JSON 5 schema defines it, with `lessThan` and `lessThanOrEqual` alike (the Linux CNA
  writes `5.10.*`); a bare number is a major version of the same scheme when it is as wide as the
  other side's first component, so `2010` against `16.0.14334.20906` stays another scheme. A version
  the record says nothing about stays "not evaluable".

- **The Docker image installs the versions in `uv.lock`, with their hashes, as in apkradar
  (maksimtech/apkradar#178).** The Dockerfile installed patchradar with `pip install`, which
  resolved the ranges in `pyproject.toml` on the day of the build: the image published for 2026.50
  carried 13 of its 24 dependencies at another version than `uv.lock`, which holds them under the
  14-day rule (measured on 2026-12-08), among them starlette 1.10.0 for 1.7.0 and uvicorn 0.56.0
  for 0.54.0. The build now runs `uv export --frozen --no-dev --no-emit-project` and installs that
  list with `pip install --require-hashes --only-binary :all:`; patchradar goes in after it with
  `--no-deps`, and `pip check` stops the build if the lock does not satisfy it. uv 0.13.9 comes
  from its own image, pinned to its digest, as a bind mount: it is in no layer of the image, and
  Renovate moves it after the same 14 days (`tests/test_docker_contract.py`).

### Security

- **SQLite FTS5 CVE-2026-159452 is accepted: patchradar asks SQLite for no FTS5.** Debian has no fix in trixie.
  The entry names no scanner, so it covers both Docker Scout and Trivy. Review by 2027-03-31.
- **glibc CVE-2026-146838 is accepted: no locale in the image uses CP1255 or CP1258.** Trivy
  reported it on 2026-12-22 against libc6 and libc-bin 2.41-12+deb13u6: glibc sets MB_CUR_MAX to 1
  for CP1255, the charset of the yi_US locale, and a buffer sized with it can overflow. Debian marks
  it no-dsa for trixie, with no point update marked on 2026-12-22, and has fixed it in sid and
  forky. Measured on amd64 and arm64 as `patchradar`: the image has only the C, C.utf8 and POSIX
  locales, `setlocale` to yi_US fails, `LANG` is C.UTF-8, and no Python code of patchradar or of
  its dependencies calls `setlocale`. The interpreter's own start-up `setlocale` reads the
  environment; with `LC_ALL=yi_US` and `yi_US.CP1255` the locale is not found, because it is not
  installed, so `LC_CTYPE` stays C and the codeset ANSI_X3.4-1968. That holds as long as nobody
  adds yi_US to the image. Review by 2027-03-31.
- **The accepted findings due on 2026-12-31 are reviewed, one by one, and three are deleted.**
  Every entry was checked against the Debian security tracker and against the published image
  (2026.50, the same as `latest`, on amd64 and arm64) on 2026-12-22, and its reason now says what
  was measured. The three Docker Scout copies of CVE-2026-119373, CVE-2026-119374 and
  CVE-2026-119379 are deleted: Scout closed them on 2026-11-03, and the Trivy entries are for the
  same package and version; if Scout reports them again, the build fails. Three reasons were
  wrong and are corrected: CVE-2026-95619 and CVE-2026-102010 are in libstdc++, which is
  installed, not in the compiler (only apt links it, and `patchradar serve` does not load it);
  CVE-2026-82560 (Pod::Text) and CVE-2026-9538 (Archive::Tar) are in Perl modules the image does
  not have; and several reasons read Debian's no-dsa as "no trixie update will come", when the
  fix can still arrive with a point release (`tests/test_security_exceptions.py` now refuses that
  reading). The util-linux entries no longer rest on "patchradar never mounts": `mount` is setuid
  in the image, and what keeps CVE-2026-76642, CVE-2026-78409 and CVE-2026-78410 out of reach is an
  `/etc/fstab` with no entry that a user may not write; CVE-2026-78408 needs a privileged
  `nsenter` that nothing runs. Reviewed on 2026-12-22. Next review by 2027-02-28 for the
  util-linux entries and CVE-2026-9538; by 2027-03-31 for the sqlite entries, CVE-2025-69720,
  CVE-2026-82560, the two libstdc++ entries and the two CodeQL entries; by 2027-06-30 for
  CVE-2026-16742. The acl entry stays at 2027-01-31.
- **Two SQLite FTS5 alerts of 2026-12-19 are accepted: patchradar never reaches FTS5.**
  CVE-2026-154739 and CVE-2026-154740 are heap overflows in SQLite's full-text search, and Debian
  has no fix in any suite. Unlike the base-image entries of 2026-12-17, the vulnerable library is
  installed, and patchradar uses it, through `aiosqlite`, for its own database. It creates only
  plain tables there and runs fixed, parameterised statements: no FTS5 table, no `MATCH`, no
  extension. Trivy reports both; Docker Scout reported them on two other Radars that morning and
  stopped that evening, so only Trivy's are recorded. Reviewed on 2026-12-22 with the other
  sqlite entries; next review by 2027-03-31.
- **Four base-image alerts of 2026-12-17 are accepted: the code they are about is not in the
  image.** CVE-2026-151128 and CVE-2026-151129 are in Perl's Module::Load, which ships in
  `perl-modules-5.40`; the image has only `perl-base`. CVE-2026-91094 is in `dpkg-source`
  (`dpkg-dev`, `libdpkg-perl`), which unpacks source packages; the image has only `dpkg`.
  CVE-2026-119586 is in the SQLite shell (`sqlite3`); the image has only `libsqlite3-0`. Measured
  in the `latest` image, rebuilt from 2026.50 on 2026-12-17, on amd64 and arm64: none of those
  packages is installed and none of the vulnerable files exists. Debian has no fix for any of
  them in trixie. Reviewed on 2026-12-22 with the other base-image entries; next review by
  2027-06-30.
- **shadow CVE-2026-150246 needed no entry.** Docker Scout reported it on 2026-12-17 against
  Debian's `shadow` 1:4.17.4-2+deb13u1; Debian fixed it in 1:4.17.5-0+deb13u1 (DSA-6714-1),
  and the `2026.50` and `latest` images were rebuilt from scratch the same day by a dispatch of
  the image workflow, and carry it on both architectures.
- **CVE-2026-148636 is accepted: the Perl module it is about is not in the image.** Docker Scout
  reported it on 2026-12-10 against Debian's `perl` 5.40.1-6+deb13u1; the flaw is in
  CPAN::Meta::YAML, which ships in `perl-modules-5.40` and `libcpan-meta-yaml-perl`, and the image
  has only `perl-base`. Measured in the `latest` image on amd64 and arm64 on 2026-12-11: neither
  package is installed and no `CPAN/Meta/YAML.pm` exists. Debian marks it no-dsa for trixie.
  Reviewed on 2026-12-22 with the other base-image entries; next review by 2027-06-30.
- **glibc CVE-2026-84243 and CVE-2026-136270 needed no entry.** Docker Scout reported both on
  2026-12-10 against libc6 2.41-12+deb13u5; Debian fixed them in 2.41-12+deb13u6 (DSA-6693-1), and
  the `2026.50` and `latest` images were rebuilt from scratch on 2026-12-11 by a dispatch of the
  image workflow, and carry it on both architectures.

- **The two glibc entries are deleted: the published image has Debian's fix.** CVE-2026-19499
  (`strfmon()`) and CVE-2026-5435 (the resolver printing functions) were accepted on 2026-11-21
  against glibc 2.41-12+deb13u4 in the image published for 2026.49, with review on 2026-12-08. The
  image published for 2026.50, built from scratch, carries libc6 2.41-12+deb13u5 on amd64 and
  arm64 (measured with `dpkg` in the pulled image), and Docker Scout reports neither.
- **The nine OpenSSL entries are deleted: the published image has DSA-6682-1.** CVE-2026-95691,
  CVE-2026-95692, CVE-2026-88823 and CVE-2026-107496 (advisory of 2026-11-10), CVE-2026-107493 and
  CVE-2026-124709 (2026-11-17), CVE-2026-84786, CVE-2026-121482 and CVE-2026-107494 (2026-11-24)
  were accepted against openssl 3.5.7-1~deb13u3 and 3.5.9-1~deb13u1, with review on 2026-12-15
  (maksimtech/apkradar#115). The image published for 2026.50 carries libssl3t64, openssl and
  openssl-provider-legacy 3.5.10-1~deb13u1 on amd64 and arm64 (measured with `dpkg` in the pulled
  image). Docker Scout closed its OpenSSL alerts by 2026-12-07T21:11Z and its analyses of the
  published image since then have no finding at all; Trivy closed CVE-2026-124709 and
  CVE-2026-107494 at 2026-12-07T18:14Z. The gate run on the alerts of 2026-12-08 is clean without
  them.
- **The zlib entry is deleted: Debian fixed it in trixie.** CVE-2026-85091 (`gz_write()` after a
  failed `write()`) was accepted as open in every Debian suite, with review on 2026-12-31.
  DSA-6613-1 (2026-11-07) fixed it in trixie at 1:1.3.dfsg+really1.3.1-1+deb13u1, which the image
  published for 2026.50 carries on amd64 and arm64 (measured with `dpkg` in the pulled image); Docker
  Scout closed its alert on 2026-11-09. The gate did not list the entry as unused because Docker
  Scout has no open alert at all, and an empty scanner is not read as a clean one. The perl and
  sqlite entries stay: Debian still lists both as vulnerable in trixie (no-dsa), and Trivy still
  reports sqlite and CVE-2026-9538 in perl.

## [2026.50] — 2026-12-07

### Changed

- **The Pythons patchradar promises follow Python's own release cycle, read as data, as in apkradar
  (maksimtech/apkradar#129).** The stable matrix, the `-dev` row, the classifiers and `requires-python` were typed
  by hand and checked only against each other.
  - **The data:** `tools/python_release_cycle.json` is a copy of Python's `release-cycle.json`,
    read on 2026-11-26. `python tools/python_cycle.py --refresh` renews it.
  - **The check against the real date** (`tests/test_python_cycle.py`): an event is due 14 days
    after it happens, moved out of a Patch Tuesday week. After that, the matrix, the classifiers,
    `requires-python` and the `-dev` row must follow it.
  - **The next two events:** 3.11's end of life (due 2027-10-18) and 3.16 final (due 2027-10-20).
  - **The image:** the Python it runs must still be supported.
- **The CHANGELOG no longer reports a review that has not happened.** The Security entries gave
  the date an accepted finding is looked at again in the past tense, as if the review were done;
  it is the deadline, the same date as `review_by` in `SECURITY-EXCEPTIONS.toml`. 4 phrases
  now read "Review by DATE", or "due for review by DATE". `tests/test_changelog_dates.py` holds it:
  no review dated after today in `[Unreleased]` or after its release in a released section, and
  every "review by" in `[Unreleased]` equal to the `review_by` of the CVE it names. Wrapped
  phrases are found too, and `today` is a parameter (#115, maksimtech/apkradar#130).
- **Renovate's weekly batch can arrive at any hour of Thursday, not only before 6am.**
  On 2026-11-26 the window opened no pull request here: the Mend-hosted app runs a repository that
  has not merged a Renovate pull request yet once a day, at an hour it picks, and that run fell
  outside it. apkradar, which has, is run every four hours and got its batch at 00:27.
  A whole day holds a daily run whatever its hour, and the batch still lands the day before the
  Friday release. Written in cron (`* * * * 4`), which Renovate recommends over the words it used
  to parse (`tests/test_renovate_config.py`).
- **Renovate replaces Dependabot's version updates, as in apkradar.** `.github/dependabot.yml`
  (pip, uv for security only, Actions and the base image, each with a 14-day cooldown) and the
  test that held it, `tests/test_dependabot_config.py`, are removed. So is the `renovate.json` at
  the root, written on 2026-08-20 with automerge for every minor and patch, which Renovate never
  ran here because the app had no access. `.github/renovate.json` is apkradar's:
  - one batch every Thursday, at any hour, and releases taken only once they are 14 days old;
  - a known vulnerability is updated at once, any day;
  - minor, patch and digest updates merge on their own once the required checks pass, and a
    major waits for a person;
  - the Actions arrive as one pull request, kept pinned to a commit with its full version;
  - the lower bounds in `pyproject.toml` are raised by hand, and the Python of the image and of
    the matrix is not Renovate's to move.

  The 14-day rule is also in uv (`[tool.uv] exclude-newer = "14 days"`), because Renovate's wait
  does not reach the `uv lock --upgrade-package` it runs (apkradar#81). The lock written under it
  changes no version: every locked release was already older. The required **Renovate gate** job
  (`tools/renovate_gate.py`) fails a Renovate pull request whose own statuses
  (`renovate/artifacts`, `renovate/stability-days`) are not green, since GitHub's auto-merge waits
  only for required checks. Tests: `tests/test_renovate_config.py`, `tests/test_renovate_gate.py`,
  `tests/test_dependency_age.py`. Alignment to apkradar, step 4 (#97).

- **Every action is pinned to a commit, with its full version.** 22 uses in 8 workflows named refs
  that can move: `@v4`, `@v7`, and `setup-python@v7.1.0`, a full version but still a tag. Their
  owners could change what these jobs run without a pull request here. Each is now pinned to the
  commit its ref pointed at on 2026-11-24, with the release beside it: checkout v7.0.1, setup-python
  v7.1.0, upload-artifact v7.0.2, build-push v7.4.0, login v4.8.0, setup-buildx v4.4.1. codeql-action's
  `@v4` had moved that day to v4.39.5, younger than the 14 days a dependency waits here: it goes to
  v4.39.3, its newest release at least 14 days old and the one apkradar pins. Each commit was checked
  against its tag. The PyPI publish action was already on a commit, but its comment named a branch,
  `# release/v1`; it now names the release that commit is, v1.14.3. `tests/test_actions_pinned.py`,
  mailradar's, keeps it so.

- **Every job runs on ubuntu-26.04, CodSpeed's too.** The benchmarks stayed on ubuntu-24.04 when the
  other jobs moved on 2026-10-02, because CodSpeed's action failed on 26.04 with "Unsupported system"
  (run 37063015887). CodSpeed's runner and action v5.5.0 (2026-10-14) support it, and the action here
  is already v5.6.3. `tests/test_runners.py`, as in apkradar, now fails if any job runs on another
  image or on `ubuntu-latest`, whose image changes on GitHub's schedule.

- **Python 3.15 is supported, and 3.16 is the row allowed to fail.** 3.15.0 went final on 2026-10-09;
  it moves from the experimental `3.15-dev` row to the stable matrix, the classifiers and the README
  badge, and `3.16-dev` takes its place as the one row with `continue-on-error`, as in apkradar.
  Nothing tied the matrix to the classifiers before: `tests/test_python_matrix.py` now holds the two
  as one list, the `-dev` row as the next minor, and the job name. The matrix jobs report as
  `Tests (Python 3.11)` … `Tests (Python 3.16-dev)` rather than `test (3.11, false)`, so main's
  ruleset can require each stable row by name. On 3.15 every dependency installs from a published
  wheel; nothing is built from source but PatchRadar itself. The `3.16-dev` row is red today, as it
  may be, and not at the install: pyyaml, libcst, librt, pydantic-core and setproctitle build from
  source there, but every test then errors at setup, because pytest-asyncio 1.5.0 calls
  `asyncio.get_event_loop_policy()`, which 3.16 removes. pytest-asyncio 2.0.0a1 handles it
  (pytest-dev/pytest-asyncio#1593); the row should turn green with 2.0 final, a major update that
  `pytest-asyncio (>=1.4.0,<2.0.0)` does not let in by itself.
- **Every job has a time limit, so a hung job no longer holds a pull request for six hours.** No job
  but mutmut set `timeout-minutes`, and GitHub's default is 360 minutes; on a required check the pull
  request, and the auto-merge this repository allows, waited that long. Each limit is about three
  times the job's longest run in its last 40 (ten minutes at least): 25 for the benchmarks, 20 for the
  published image, 10 for the rest. Two jobs wait on purpose and get more than their runs suggest, so
  they still say what they were waiting for: Security Posture 40, past the 20 minutes it waits for the
  scanners and three times its longest run, and publishing 30, past the 15 minutes it waits for PyPI to
  show and install the new version; the test reads both waits from the workflows
  (`tests/test_job_timeouts.py`, maksimtech/apkradar#113).

- **Docker Scout no longer fails on GitHub's anonymous rate limit, and runs one version this repository
  chose.** docker/scout-action downloads its ~190 MB binary from api.github.com without authentication,
  on the 60-an-hour budget of the runner's address, which GitHub-hosted runners share; when others have
  spent it the scan fails with "Unexpected HTTP response: 403" before looking at the image, and Security
  Posture after it is skipped (here on 2026-11-21). `.github/scripts/fetch_scout_binary.sh` now fetches
  the binary with the job's token first and puts it where the action uses a binary already in place,
  after checking that the release tag is the pinned commit and that the file has the SHA-256 GitHub
  publishes. The image workflow checks out the version it builds, so for a rebuild of a version older
  than the script it warns and lets the action download as before. The action was
  `docker/scout-action@v1` for the weekly scan, a tag its owner moves (v1.30.0 since 2026-11-20), and
  v1.24.0 for the image's: both are now pinned to the commit of v1.29.0, as in the other Radars
  (`tests/test_scout_binary.py`). Sources:
  [docker/scout-action#116](https://github.com/docker/scout-action/issues/116).

- **Coverage reaches this repository's Codecov project again.** The upload authenticated with a
  `CODECOV_TOKEN` secret, and Codecov files an upload under the project its token belongs to: the
  secret here held exeradar's token, so every report since at least 2026-10-17 went to exeradar's
  project, and `codecov/patch` waited on #111 for one that never came. The upload now uses OIDC
  (`use_oidc: true`, `id-token: write` on the test job): GitHub tells Codecov which repository the job
  runs in, and there is no secret left to mix up. The test that required the token now requires OIDC
  and forbids the secret (`tests/test_codecov_contract.py`). Same as maksimtech/mailradar#135 and
  maksimtech/cookieradar#104.

### Fixed

- **A nested Normattiva point no longer overwrites the point that holds it (#155).** Every
  `pointedList-rest-akn` at any depth in a paragraph was read as one of its points, so a list
  inside point `a)` whose first item is also `a)` was written over it: the cited `(1)(a)` would
  have carried the sub-point alone. Only the outermost lists are the paragraph's points now; a
  nested one stays in the text of its point. Latent: no recorded Normattiva page has nested lists.
- **An MSRC entry is described by what MSRC wrote, not by its title (#149).** The description was
  read from the note of Type 1, which no entry has: MSRC's "Description" note is Type 2 in every
  recorded document. Every MSRC entry was described by its title, "Windows Kernel Information
  Disclosure Vulnerability" for CVE-2026-102187 where MSRC writes "Use of uninitialized resource in
  Windows Kernel allows an authorized attacker to disclose information locally." The note is read
  now, as plain text: it is HTML, and NVD's descriptions are text. An entry whose Description is
  empty, as for another vendor's CVE listed by MSRC, keeps its title.
- **A pre-release of the fix is no longer judged "not affected" by it (#137).** Any run of
  lower-case letters after the last number was a version ordered after the release, as OpenSSL's
  1.1.1a is. So `2.0beta`, `2.0rc` and `2.0alpha` came after 2.0, and a CVE fixed in 2.0 left each
  of them "not affected". Only OpenSSL's notation is a version now: one letter (`1.1.1t`), or `z`
  and more letters (`1.0.2za` … `1.0.2zh`). Any other run of letters is not a version, and the
  verdict is "not evaluable", as it already was for `8.9b1` and `1.0-rc1`. A single letter stays
  ambiguous (`2.0b` may be a beta) and is read as OpenSSL's.
- **A law page whose charset is no text encoding is a fetch error (#153).** httpx keeps any
  charset `codecs.lookup` knows, and `base64`, `hex`, `rot13` and `zlib` are codecs but no text
  encodings: decoding the body with one raised `LookupError`, which nothing caught. A 200 with
  `Content-Type: text/html; charset=base64` skipped the EUR-Lex fallback and the cache, and no
  provision was cited. It is now a `LawFetchError` that names the charset, and the fallback and the
  cache apply as for any other fetch error.
- **"in trixie" names the version of each of the release's suites (#139).** `patchradar debian`
  printed `in trixie: 2.0.17-1` for anope CVE-2024-30187, and dropped `trixie-security:
  2.0.17-1+deb13u1`, which is what an image with the security suite runs. In the tracker dump of
  2026-11-26 that was 33,779 of the 83,547 pairs listed for trixie. Preferring the security suite
  would be as wrong: openssl's point release put 3.5.9 in trixie while trixie-security still has
  3.5.7. So the release's own version stays, and the other suites follow it when they ship another
  one: `in trixie: 2.0.17-1 (trixie-security: 2.0.17-1+deb13u1)`. The same in `Standing.describe()`.
- **A merged row takes the severity with the score (#151).** When two sources report one CVE,
  the first one's fields are kept and the second only fills what is missing. The score and its
  CVSS version moved together, but the severity stayed behind. Debian's urgency `unimportant` is
  LOW with no score, so a CVE that Debian reported before NVD read "8.1 v3.1 LOW" (CVE-2026-48092,
  7zip in trixie). The API scan runs Debian before NVD by id, so this could hit any open CVE older
  than the NVD window. The Debian dump of 2026-11-26 rates 1,653 open CVEs LOW this way. When the
  score is taken from the second source, its severity is taken too. If that source gives none, the
  severity is read off the score's own scale. A score that was already there keeps its severity. The CLI does not merge
  Debian records, so the legal check is unaffected.
- **An MSRC entry is dated by its earliest revision, not the first one listed (#145).** MSRC does
  not keep `RevisionHistory` in order: the recorded September document lists CVE-2026-80803 as 2.0
  then 1.0, October lists CVE-2026-100209 as 1.1 then 1.0. Dated by a later revision, an entry
  passed the time window although it was published before the window began. `--days 31` on
  2026-11-13 at noon reported CVE-2026-100209, published on 2026-10-13. The test helper that read
  the fixture's dates made the same assumption, and is fixed with it.
- **Normattiva's footnote references and omissis are not hashed as law text, and the law's own
  brackets are kept (#147).** Normattiva shows amended text as `((…))` in an `ins-akn` element,
  and uses the same element for `((57))`, a reference to a footnote, and `((...))`, where words
  were repealed. Every `((` and `))` was replaced by a space, and a `))` closing a nested reference
  ("lettera b))") went with them.
  Latent here: art. 24 of D.Lgs. 138/2024, the one article cited from Normattiva, has no
  markers on its page; in apkradar and cookieradar CdC 49 and 21 were hashed with " 57".
  The markers are now dropped and only Normattiva's brackets removed, on the page's tree. Each
  cached entry records the version of the normalisation (`normalisation`, 2), and an entry from
  before whose hash moved is replaced without "the text … changed since the last audit": the
  code moved it, not the law. Same change as maksimtech/apkradar#161.
- **The release image is built from scratch, so Debian's patches reach it.** `docker.yml` read the
  layer cache of earlier builds (`cache-from: type=gha`), and a cached `apt-get upgrade` layer keeps
  Debian's fixes out: mailradar's workflow did the same, and its release image of 2026-12-07 shipped
  openssl 3.5.9-1~deb13u1 three days after DSA-6682-1 had published 3.5.10-1~deb13u1. Every image
  this workflow publishes is now built with `no-cache: true`, no
  `cache-from` and a fresh pull of the base image, and `tests/test_docker_contract.py` fails if one
  is not. Same change as maksimtech/mailradar#218.

### Security

- **One private reporting channel on GitHub, the same in every Radar (#143, maksimtech/apkradar#153).** `SECURITY.md` already offered both channels here; it now says what follows a report, in the
  same words as the other five Radars.
  Reports are acknowledged within 7 days, and a vulnerability is disclosed in coordination with the
  reporter, who is credited in the advisory and the CHANGELOG if they wish.
  `tests/test_security_policy.py`, the same in all six, holds the two channels, that line, and a
  report link that names this repository and no other.
- **A version from a tag or the dispatch form is checked to be a release before it is written
  (#141, maksimtech/apkradar#151).** `docker.yml` wrote the dispatch input, `v` stripped, straight
  to the step outputs: a newline in it would have added outputs and image tags of its own, in a job
  that then logs in to Docker Hub. `publish.yml` wrote the release's tag the same way. Both now
  refuse anything that is not a CalVer release (`2026.49`, an optional `v` aside) before writing
  it, and print a refused value with `%q`. `tests/test_workflow_inputs.py`, the same in all six
  Radars, holds it, and the two forms that became code elsewhere (`${{ }}` in a script, a shell
  variable in a `python -c` string), which never appeared here.
- **Release tags are signed (#117).** `scripts/release.py` left the tag to `gh release create
  --target`, which makes it on GitHub, lightweight and unsigned: 2026.40 to 2026.49 carry nothing
  that ties them to the maintainer's key, unlike the other five Radar. `release.py` now:
  - makes the tag on the checked commit, annotated and signed (`git tag --sign`);
  - checks it with `git verify-tag`;
  - pushes the tag alone;
  - creates the release with `gh release create --verify-tag`, which refuses to make a tag of its
    own.

  If the tag cannot be signed or does not verify, it stops: nothing is pushed and no unsigned tag
  is left behind. The name stays bare CalVer (`2026.50`), which the `pypi` environment's `20*`
  rule matches. Existing tags are not re-signed. `tests/test_release_through_pr.py` signs with a
  test SSH key on a real bare repository, and checks that a key that cannot sign stops the release.
- **The job PyPI trusts installs and runs nothing, as in releaseradar and exeradar.** `publish.yml`'s
  `build-and-publish` held `id-token: write` while it installed the newest `build` and `hatchling` of
  that minute, built in an isolated environment that fetched an unpinned hatchling again, and after
  the upload installed the release with all its runtime dependencies from PyPI. A package
  compromised like `agent-framework` on 2026-11-18, whose `.pth` file mints OIDC tokens at every
  Python start-up, could have published a release under this project's name from there
  (maksimtech/apkradar#135, #120). The workflow now has three jobs:
  - `build`, without the token: installs the build tools with `pip install --require-hashes` from
    `.github/requirements-build.txt` (compiled with `uv pip compile --universal` under the 14-day
    rule, kept by Renovate's pip-compile manager), builds with `--no-isolation`, and uploads `dist/`;
  - `publish`, the only job with `id-token: write`: downloads `dist/` and uploads it with
    `pypa/gh-action-pypi-publish`, with no checkout, no Python and no command of its own;
  - `verify`, without the token: the wait for the index and the install check, unchanged.

  A release publishes, as before: `publish` and `verify` run on the `release` event only, since the
  tags here have no `v`. `workflow_dispatch` is new and is a dry run that builds and stops.
  `tests/test_publish_contract.py` holds the layout.
- **The three open OpenSSL entries now state OpenSSL's advisory of 2026-11-24.** The entries for
  CVE-2026-107494 (QUIC), CVE-2026-84786 (DANE) and CVE-2026-121482 (CRL distribution points) said
  there was no OpenSSL advisory yet. Since that morning `secadv/20261124.txt` rates all three Low and
  names 3.5.10 as the fix, released on 2026-12-01 and shipped by Debian in DSA-6682-1 on
  2026-12-04 (see the entry on DSA-6682-1 below). The CVE-2026-107494
  entry is wrapped again, since its lines had been joined into one. Its reachability is now measured
  in the image built from main (`ldd` on every ELF file): the system libssl is loaded only by
  Python's `_ssl`, apt and the `openssl` binary, and nothing in the image speaks QUIC or HTTP/3.
- **CVE-2026-107494 (OpenSSL, QUIC) is accepted until Debian ships a fix.** Trivy reported it on
  2026-11-23 against openssl 3.5.9-1~deb13u1 in the image, first on #118's scan, and Security Posture
  failed there. The fix for CVE-2026-84784 (OpenSSL advisory of 2026-09-29, rated Low) was incomplete,
  and a malicious QUIC peer can still exhaust the QUIC stack's memory with retransmitted
  NEW_CONNECTION_ID frames. OpenSSL's advisory of 2026-11-24 names 3.5.10 as the fix. It is not
  reachable here: Python's ssl exposes no QUIC, and patchradar's TLS is httpx over TCP. The entry has
  no `source`, since Docker Scout reads the same package. Review by 2026-12-15, with the other OpenSSL
  entries (maksimtech/apkradar#134).
- **CVE-2026-121482 (OpenSSL, CRL distribution points) is accepted until Debian ships a fix.** Docker
  Scout reported it on 2026-11-22: a certificate with very many CRL distribution points, verified with
  CRL checking enabled, costs CPU time quadratic in their number (openssl/openssl#33546, fixed in
  3.5.10). It is not reachable here: patchradar's only TLS is httpx with Python's
  default context, which enables no CRL checking. Review by 2026-12-15 with the other OpenSSL entries
  (maksimtech/apkradar#124).

- **CVE-2026-124709 (OpenSSL, QUIC) stays accepted now that Trivy reports it too.** Debian moved trixie
  to openssl 3.5.9-1~deb13u1, which a fresh build installs, and on 2026-11-21 Trivy reported the issue
  against it; the entry was written for Docker Scout alone and Security Posture failed. 3.5.9 does not
  fix it (it is fixed in 3.5.10), and it is still not reachable:
  Python's ssl exposes no QUIC. The entry now holds for any scanner. Review by 2026-12-15 with the
  other OpenSSL entries.

- **CVE-2026-84786 (OpenSSL, DANE) is accepted until Debian ships a fix.** Docker Scout started
  reporting it on main on 2026-11-21, and Security Posture failed. A DANE-enabled TLS client may
  dereference a NULL pointer on unusual certificate and TLSA records; the fix is
  openssl/openssl#33634, in 3.5.10. It is not reachable here:
  Python's ssl exposes no DANE and patchradar reads no TLSA record. Review by 2026-12-15 with the
  other OpenSSL entries (maksimtech/apkradar#116).

- **Two glibc issues Debian has already fixed are accepted for Docker Scout until this release is
  published.** On 2026-11-21 Docker Scout reported CVE-2026-19499 (`strfmon()`) and CVE-2026-5435 (the
  deprecated resolver printing functions) as high against glibc 2.41-12+deb13u4 in the image published
  for 2026.49. Debian fixed both for trixie in 2.41-12+deb13u5, which the image built from this source
  has (`apt-get upgrade`), and Trivy, which reads that image, does not report them. Neither is reached:
  nothing formats money, and the feeds are fetched through `getaddrinfo()`, which prints no record. The
  entries are due for review by 2026-12-08 and are deleted once the new image is out
  (maksimtech/apkradar#121).

- **The OpenSSL entries record Debian's fix (DSA-6682-1).** OpenSSL released 3.5.10 on 2026-12-01,
  and Debian shipped it to trixie-security on 2026-12-04 (3.5.10-1~deb13u1), fixing every OpenSSL
  issue accepted here. The nine entries still said Debian had no fixed package, and that the entry
  would fail the build as unused once it arrived; an entry whose alert is closed is listed as not
  reported any more, which does not fail. They now state the fix, and that they hold only until
  the scanners have read this release's image, built from scratch; they are deleted once that
  holds. Review by 2026-12-15, unchanged.

## [2026.49] — 2026-11-18

### Security

- **The web UI answers only to its own names: DNS rebinding is refused.** The server never looked
  at `Host`. A page on a name the attacker controls, made to resolve to 127.0.0.1, is the same origin
  as `http://that-name:8000` for the browser, which therefore sends `Sec-Fetch-Site: same-origin`, an
  `Origin` equal to `Host`, and lets the page read the answers: the bug hunt of 2026-11-17 added a
  watchlist entry and read `GET /api/watchlist` — the software installed and its versions — with
  `Host: rebind.evil.example:8000`, so "a page you visit cannot add to your watchlist" did not hold.
  Every request, reads and `/static` included, is now refused with 421 Misdirected Request unless its
  `Host` is `localhost`, `127.0.0.1` or `[::1]` on the port the server listens on (or with no port),
  the address the connection arrived on, or a name in the new `PATCHRADAR_ALLOWED_HOSTS`
  (comma-separated, `name` for any port, `name:port` for that one, no wildcard); a missing or
  malformed `Host` is a 400. For a browser that sends no `Sec-Fetch-Site`, the write guard compares
  `Origin` with those hosts, port included, instead of with the request's own `Host`, which the
  rebinding page sets; an `Origin` with brackets around something that is not an IPv6 address, such
  as `http://[1.2]`, is a 403 where it was a 500. Who reaches the UI through a reverse proxy that passes its own `Host`, a LAN
  name or a Docker port other than 8000 adds that name to the variable; `docker-compose.yml` and
  `.env.example` pass it through. `tests/test_host_check.py`.

- **opentelemetry-api 1.45.2** in `uv.lock`, from 1.45.1. The older release parses a `traceparent`
  header in quadratic time, a denial of service (CVE-2026-126360, GHSA-mf5v-w3w3-f6cg, medium,
  published 2026-11-13); 1.45.2, on PyPI since 2026-10-29, is the release the advisory names as fixed.
  It arrives through fastapi, so `uv lock --upgrade-package opentelemetry-api` moved that one entry and
  nothing else. Dependabot raised the alert on 2026-11-14 but opened no pull request.

### Changed

- **The sqlite3 findings say what Debian decided, and Trivy's two new ones are recorded.** On
  2026-11-09 Trivy began reporting CVE-2026-119374 and CVE-2026-119379, which only Docker Scout had
  reported, and Security Posture failed on main. Both now have a Trivy entry beside the Scout one.
  The sqlite3 entries also said there was no fixed version anywhere and that they waited for Debian:
  Debian has since fixed the three CVEs in sid (3.54.1-1) and marked them no-dsa for trixie, so no
  trixie update will come. They stay accepted on the ground they already gave, that no code of the
  project reaches the flawed parts of SQLite, until 2026-12-31, when the question becomes a base
  image with a fixed sqlite3.

- **Dependabot proposes a release once it is 14 days old, and actions arrive as one pull request.**
  The Radar take a dependency at least 14 days after its release unless a known vulnerability makes the
  older version the risk; without a cooldown Dependabot opened twelve pull requests across the Radar on
  2026-10-29 and 2026-11-02 for releases two to thirteen days old. `.github/dependabot.yml` now sets a
  14-day cooldown on every ecosystem — Dependabot's security updates are not subject to it — and groups
  the GitHub Actions updates into one weekly pull request. `tests/test_dependabot_config.py` holds both.

- **Trivy scans the image a pull request builds; Snyk is gone.** As in maksimtech/apkradar#54: of what
  `snyk.yml` ran, only the container scan worked. Snyk Open Source stopped on `SNYK-OS-PYTHON-0013`
  ("Missing required packages") here too, so its check on new dependency issues let everything through;
  Snyk Code repeated CodeQL, Bandit and SonarCloud; and the free plan's monthly test quota, shared by the
  Radar, was spent. `trivy.yml` now builds the image and scans it before merge, with no token and no
  quota. The Snyk-sourced entries left `SECURITY-EXCEPTIONS.toml`, their reasons moving into the entries
  of the scanners that still report the same CVEs; `tests/test_trivy_workflow.py` holds the image scan,
  and `tests/test_workflow_set.py` keeps `snyk.yml` retired.
  Its first run reported nine CVEs in the base image's Debian packages (util-linux ×4, ncurses, systemd, perl, sqlite3, acl), all
  without a fix in trixie and none in code this tool runs; with the three sqlite3 CVEs Docker Scout raised
  on `main` on 2026-11-02, which had turned Security Posture red, they are recorded in
  `SECURITY-EXCEPTIONS.toml` to wait for Debian, as the maintainer decided that day for every Radar.

- **The acl exception is reviewed, and runs to 2027-01-31.** CVE-2026-54369 was due on 2026-11-30,
  after which Security Posture would have failed on its own. Read again on 2026-11-17: still no-dsa
  for trixie (Debian bug 1141110), acl 2.4.0 only in forky and sid, nothing in
  trixie-proposed-updates, and the last point release still 13.7 of 2026-09-12. The new date falls
  after the 13.8 point release that is due.

### Fixed

- **The law check carries mailradar's fixes of 2026-11-17 (maksimtech/mailradar#103).** `law_fetcher.py`
  and `law_cache.py` were the copies mailradar had before that pull request, apart from the variable
  `PATCHRADAR_HOME`; they are now its copies after it, with the same name kept.
  - *A citation is "verified" only when the reference it cites is in the text downloaded now.* The
    check looked at the article: with article 32 in Cellar's page and paragraph 2 missing from what was
    parsed, the citation of `32(2)` for a critical CVE fell back to the cache, old SHA-256 and date
    included, under "verified against Cellar", or stood beside `SHA256: not available` with an empty
    cache. A missing reference now makes the act a fetch failure.
  - *A failed download always reaches the EUR-Lex fallback and the cache*: a redirect to a host httpx
    cannot encode (`http://xn--/DOC_1`) raised `idna.core.IDNAError` out of the whole law check.
  - *Redirects stay on the source's host* (publications.europa.eu, eur-lex.europa.eu, www.normattiva.it,
    default port), so the hosts in `docs/nis2-compliance.md` are the only ones the check can reach.
  - *A page is read up to 32 MiB, and a fetch ends after 120 seconds*, redirects included.
  - *A change in the law is reported even when the cache cannot be written*: the comparison was made
    by the save, so with a read-only cache a changed text was cited without the warning and an unchanged
    one was dated to the day of the audit. `law_cache.merge` now runs before the save.
  - *Statuses name the source that was tried.* `ActStatus` carries `tried`, `failure` and `reason`, and
    `scan` prints "Cellar answered without the text cited" or "Cellar and EUR-Lex unreachable" where it
    printed "EUR-Lex unreachable" whatever had happened.
  - *A deeply nested `law_cache.json` is an empty cache*, not a `RecursionError`; Normattiva's "-bis",
    "-ter", ... paragraphs can be cited on their own.

- **The law check no longer cites CVEs the same scan judged "not affected".** `scan` handed every CVE
  found by name to the law check, verdict or not: for 7-Zip 26.06 it printed "not affecting it: 2" and
  then cited CVE-2025-0411 (fixed in 24.09) and CVE-2026-14266 (fixed in 26.02) under GDPR art. 25 and
  art. 32, and a critical unpatched one would have reached D.Lgs. 138/2024 art. 24 too. Only the CVEs
  that affect the installed version, could not be evaluated, or belong to an entry matched by name are
  cited now. The API runs no law check, so it had nothing to change.

- **A CPE typed with capitals no longer turns every CVE into "not affected".** `add --cpe` and
  `POST /api/watchlist/{name}?cpe=` accepted `cpe:2.3:a:Mozilla:Thunderbird` as typed, and the verdict
  compared its vendor and product with NVD's lower-case `cpeMatch` names as strings: nothing matched, so
  every CVE of the program was judged "not affected" and hidden from the table — a false all-clear. CPE
  2.3 names match without regard to case: the CPE is now stored in lower case, and the verdict compares
  vendor and product without regard to case, which also covers entries stored before.

- **"Affected" only when NVD's statement is about the version alone.** The verdict read the version of a
  `cpeMatch` entry and ignored the rest: the fields after the version and the AND configuration around
  it. On NVD's own records (2026-11-17), Chrome 150 on Windows was "affected" by CVE-2026-16424, which NVD
  lists for Chrome *on Android* only, and Chrome 151 by CVE-2026-17709, macOS only; Firefox ESR 115.17.0
  was "affected, fix in 131.0.2" by CVE-2024-9680, whose ESR line was fixed in 115.16.1; and 7-Zip 4.43
  was affected by entries written `7-zip:4.43:beta`. The watchlist knows the version and the CPE, not the
  operating system: a range that contains the version only on a platform an AND configuration requires,
  or only for an update or edition the watched CPE does not name, now gives "not evaluable" with the
  condition in the reason ("NVD lists it as affecting 150.0.7871.100 only on Android"). A CPE that names
  its edition or update (`cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*`) is judged on those ranges only,
  in the CLI and the API alike. A `-` counts as a condition only where the record names the product with
  another value in the same field, so VS Code's lone `target_sw: -` changes nothing.

- **The exploited CVEs of a product with a CPE are found whatever CISA calls it.** The KEV collector
  matched the watchlist name against CISA's `vendorProject` and `product` only. CISA files Chrome under
  "Google / Chromium V8", "Chromium Mojo", "Chromium" and so on: on the 2026-11-17 catalogue, "chrome"
  matched 6 of the 72 exploited Chrome CVEs, and a scan reported the other 66 as not known to be
  exploited. For an entry with a CPE the catalogue is now also read through NVD, which flags every CVE in
  KEV and maps it to the products it affects (`hasKev` with `virtualMatchString=cpe:2.3:<part>:<vendor>:
  <product>`, one paged request per entry): for `cpe:2.3:a:google:chrome` it returned the 72 and six more
  whose CISA entry names no browser (Adobe Flash Player, WebRTC, Skia, Dawn). NVD's records come with
  them, so those CVEs are judged without a lookup by id each. An alias table (chrome → Chromium) was the
  alternative; it would have fixed one product and left every other one CISA names by a component as it
  was. Entries without a CPE are still matched by name; if NVD cannot be asked, the name's matches stand
  and the scan says it is incomplete. `docs/nis2-compliance.md` lists the new query.

- **The weekly mutation run gets past its stats phase again.** It had been red since 2026-10-24, four
  Saturdays, on `assert [13226] == []` in `tests/test_sql_is_not_formatted.py`. mutmut runs the suite
  from `mutants/`, where database.py holds every mutant beside the code, and one of them drops the
  statement from `db.execute(sql, params)` and leaves the parameters, a tuple built with `*` and `+`,
  where the check expects the statement; a few dozen more repeat the listings' ORDER BY, which another
  test of the file counts. The three checks now read the database.py in the repository, the same path
  without `mutants/`, so they hold or fail under mutmut exactly as they do in the ordinary run. The new
  test has mutmut build its copy of the real database.py and reproduced the failure before the fix.

- **The README's badges render, and none states the version by hand.** The README is also the long
  description on PyPI. The PyPI badge had been pasted into its own URL and showed as a broken image; it
  is one badge again. The static `calver-2026.8.2` badge named a release two months old; it now says
  the project uses CalVer, and the version is left to the PyPI badges, which ask PyPI.
  `tests/test_readme_badges.py` holds both.

- **Changelog headings.** 2026.40 had two `### Changed` sections, now one; 2026.48 was dated
  2026-10-23 with a hyphen, and is now dated 2026-10-24, the day of its tag, with the em dash the other
  releases use.

- **The two CodeQL exceptions name the lines CodeQL reports.** Their `where` said `api/main.py:69` and
  `ui_harness.js:45`; the open alerts are at lines 145 and 73, the same warning and the same setter,
  moved by the code around them. Only the text changed: the gate matches an exception by rule and path.

- **Security Posture reads every page of alerts.** The code scanning API returns at most a hundred
  alerts per call, and the gate read one page of each list. Found in cookieradar on 2026-11-13
  (cookieradar #70): a pull request with 123 open alerts and main with 142, three exceptions whose
  findings sat past the hundredth read as matching nothing, and the gate failed on a product whose every
  alert was explained; read the other way, an unexplained alert past the hundredth would not have been
  seen at all. This repository had 49 open on main on 2026-11-15, so its gate had not met the limit yet.
  Each of the four reads now goes through `gh api --paginate --slurp` and joins the pages; a failed read
  still fails, so an unreadable list is not taken for an empty one.
  `tests/test_security_posture_workflow.py` runs the step's own function against a stand-in `gh` that
  answers in two pages.

- **Docker Scout scans the image as soon as it is published, and Security Posture reads that scan.**
  The scan reads `latest` from Docker Hub but ran only on a push to main, weekly or by hand: after the
  certifi release the gate stayed red on the replaced image until both were dispatched by hand.
  `docker-scout.yml` now follows the image workflow (`workflow_run`, successful runs only) and
  `security-posture.yml` follows the scan. `docs/nis2-compliance.md` already said the scan ran on every image build; now it does, and `tests/test_scan_after_publish.py`
  holds them together.

- **A release no longer goes red because the index answered the check before it had caught up.** After
  the upload, *Publish to PyPI* installs the new version into a fresh venv to prove it installs.
  That was a single `pip install`, given no retry on the ground that the job has one resolver.
  apkradar 2026.48 disproved it on 2026-11-16: the wait saw the version at 15:04:30 and the install
  three seconds later, on the same runner, was told it did not exist, on a release that was fine.
  The install now goes through `.github/scripts/install_from_pypi.sh`, which asks again (ten
  attempts, 30 s apart) until it succeeds or names the version it could not install: the same
  script, and the same `tests/test_install_from_pypi.py`, in all six Radar.

- **Security Posture gives no verdict on a failed Docker Scout scan.** It ran after every Scout run,
  failed ones included. On 2026-11-16 exeradar's Scout stopped on a 403 before scanning, and the
  gate went green on the previous scan's alerts. It now runs on a `workflow_run` only when the scan
  succeeded, as Scout itself does after the image workflow. Push, pull request, schedule and manual
  runs are unchanged.

- **Dependabot reads `uv.lock` for security updates.** patchradar's `uv.lock` held opentelemetry-api
  1.45.1 with a Dependabot alert on it from 2026-11-14, and no pull request came, because no entry
  of the configuration read `uv.lock`. A `uv` entry with `open-pull-requests-limit: 0` stops version
  updates for uv, so pip's remain the one weekly stream, and leaves security updates to arrive.

## [2026.48] — 2026-10-24

### Security

- **certifi 2026.10.19** in `uv.lock`, from 2026.7.22. The older bundle trusts emSign root CAs whose
  intermediate CA keys were compromised (GHSA-6q48-6c7w-9gw2, critical, published 2026-10-20);
  2026.10.19 is the release the advisory names as fixed. The Security Posture gate stopped every pull
  request on it.

### Fixed

- **A critical CVE with no patch now cites art. 24 of d.lgs. 138/2024, not art. 21 of the NIS2
  directive.** The directive binds the Member States; in Italy the duty of essential and important
  entities to take security measures is art. 24 of the decree that transposes it, downloaded from
  Normattiva. The scope note points to art. 3 of the decree, and the note on CVEs not yet analysed names
  the decree. `docs/nis2-compliance.md` says when Normattiva is now contacted.
- **A verified text names the source it came from.** EU acts are downloaded from Cellar
  (publications.europa.eu), with EUR-Lex only as the fallback, but the report said "verified against
  EUR-Lex" whichever answered. It now says Cellar, EUR-Lex or Normattiva, as the case was;
  `law_checker.check` takes an optional HTTP client, so the path can be tested on recorded answers.
- **`bump_version.py` left `uv.lock` behind.** `pyproject.toml` holds the version statically, so the
  lock records it too, and the bump moved only the other two files: on 2026-10-17 Quality refused the
  2026.47 bump with "The lockfile at `uv.lock` needs to be updated", and the lock was moved by hand on
  its branch. The bump now moves the project's own entry, and nothing that only shares the number, and
  commits it; a test holds the lock to the version `pyproject.toml` states, so the suite the bump runs
  refuses one that falls behind.

## [2026.47] — 2026-10-17

### Added

- **The scan judges CVEs against the installed version** (docs/DESIGN.md §5). A scan found the
  CVEs that name a product and could not say which affect what is installed: for Notepad++ the
  recorded NVD answer holds 21, of which 11 concern other versions or another product, and all
  21 were listed and ranked. `patchradar add <name> --version <v> --cpe <cpe>` records the
  installed version and the product's CPE — typed by a person, never guessed, checked for form
  (`notepad++` is refused with NVD's `notepad\+\+`) — in five new watchlist columns, migrated
  into existing databases. Each CVE NVD returned is then *affected*, *not affected* or *not
  evaluable*, from its own `configurations` (`affected.judge`); "cannot tell" never becomes
  "not affected". The table lists the first and the last, `--all` the rest; one line gives the
  split, one what an update closes, and the NVD caveat is always printed. Entries without a
  version are scanned by name, and the scan says which. `list` shows version and CPE. The
  verdict is not stored yet (§5.5): `status`, the API and the web UI are the next step.
- **The verdict is kept, and the API judges too** (docs/DESIGN.md §5.5). In `cve_software`, per
  product, with the installed version it was given for: after a new `--version` the old verdict
  is not shown until a scan judges the new one. `patchradar status` and `/api/cves` show it;
  `POST /api/watchlist/{name}` takes `version` and `cpe` with the CLI's checks, `GET
  /api/watchlist` adds `entries`, and `POST /api/scan` judges with the CLI's function
  (`affected.mark`) and returns the split per product in `verdicts`.
- **A CVE from KEV or MSRC alone is judged through NVD's record of it.** They carry no
  `cpeMatch`, so for an entry with an installed version such a CVE could only be "not
  evaluable" — and KEV's are the ones being exploited. For an entry that can be judged, the
  scan, CLI and API alike, now asks NVD about each by id (`nvd.records_for`, `cveId=`), paced
  like every request to NVD, and merges the record in, score included. When NVD cannot be
  asked, the CVE stays not evaluable and the scan says so (the API in `errors`).
- **`status` and `/api/cves` rank as a scan does.** CISA's exploitation facts and the CVSS v4.0
  exploit maturity travelled in the scan's records and were not columns, so the next `status`
  listed by publication date and an exploited CVE from 2023 sat under every new 5.3. They are
  stored now (`known_exploited`, `kev_ransomware`, `kev_date_added`, `kev_due_date`,
  `cvss_exploit_maturity`), refreshed by each scan that brings them — CISA lists a CVE long after
  NVD publishes it — and the listings are ordered by `priority.sql_order`, built from the rules a
  scan ranks by; a test runs one set of rows through both. An index on that order makes the full
  listing faster than the date order was (1.0 ms against 1.45 ms on the benchmark's 500 CVEs).
  `/api/cves` rows carry `priority`, `priority_reason` and the KEV fields; `status` has a Priority
  column.
- **`patchradar import --accept "<name>"` writes what a person confirmed.** `import` proposes and a
  person confirms, and until the watchlist had the columns the confirmation had nowhere to go.
  Named once per product, a product the survey identified completely — Chrome, Edge — is watched
  with the registry's version and its vendor source in `vendor` and `product_id`. One it did not
  identify (a source without its product, a component, a program nothing answers for) is refused
  with the survey's reason, and the command exits 1; without `--accept` nothing is written.
- **The web UI shows what is installed and the verdict.** The watchlist shows the version beside
  each name; the add form takes a version and a CPE, sent with the CLI's checks, and a refused CPE
  comes back with NVD's form. The table gains Priority and Verdict columns ("not checked" for a
  product matched by name), and the CVEs that do not affect the installed version are counted and
  hidden behind one button, as `scan` does without `--all`. A scan's message gives the split per
  judged product.
- **docs/DESIGN.md.** The code referred to "the versionradar design, §5" for these columns; the
  text was never committed and could not be found. It is reconstructed from what `affected.py`,
  `inventory.py` and `tests/test_priority_wiring.py` already committed to.

- **VulDB as a scan source** (`patchradar.collectors.vuldb`), queried only when
  `VULDB_API_KEY` is set; the key travels in the `X-VulDB-ApiKey` header and the software
  name as the search term. Pushed straight to main on 2026-10-12 without an entry here.
- **`docs/nis2-compliance.md`: the answers to the seven questions a customer subject to NIS2
  asks a software supplier, with only what the repository can back.** Written in Italian, for
  customers under d.lgs. 138/2024. Where the answer is "no" it says no: there is no penetration
  test and no second reviewer, and the web interface has no access control worth the name —
  `PATCHRADAR_API_KEY` guards the writes, while the watchlist and the CVEs found are readable
  by anyone who reaches the port, with the key set or not (measured on 2026-10-11 against
  `patchradar serve`), over plain HTTP; the image listens on 0.0.0.0 and `docker-compose.yml`
  publishes it on loopback only. It lists every host a scan contacts and what each receives —
  the watched names to NVD as keywords, the CVE ids found to FIRST, a month to MSRC, nothing
  to CISA and the Debian tracker, which are downloaded whole — where the watchlist is stored
  (`~/.patchradar/patchradar.db`, a path `PATCHRADAR_HOME` does not move) and every section of
  what the inventory collector reads. `tests/test_nis2_evidence.py` compares the hosts with
  the ones the networked modules name, the endpoint table with the app's routes and the key
  each asks for, the inventory table with the collector's sections, and refuses "NIS2-ready",
  "no data sent to third parties" and similar claims anywhere in it, in `SECURITY.md` or in
  the README.
- **Every release carries SBOMs and dated scans** (`.github/workflows/sbom.yml`): CycloneDX 1.5
  of the image, Debian packages included (Syft), and of the Python environment
  (cyclonedx-py), plus Trivy reports of the image and of the repository at the tag, and a note
  giving the commit and Docker Hub's digests and saying that a CVE scan is not a penetration
  test. It runs after "Build and Push Docker Image" has pushed the image of a release, and
  takes the tag as this repository cuts it, bare (`2026.46`), not with the `v` the other Radar
  use; on demand it attaches the files to a release that is already out.
- **`SECURITY.md` says how vulnerabilities are found, how fast they are answered, how
  customers are told and how to roll back.** A fix ships with the next release; for CVSS 9.0
  or more, customers who gave a security contact hear within 48 hours. Reports go to
  security@maksimtech.com; GitHub's private vulnerability reporting stays open.
- **`uv.lock`**, written by uv 0.12.18, and a Quality step that fails when it falls behind
  `pyproject.toml`.

### Fixed

- **`windows 11` found nothing in MSRC.** MSRC titles an entry by component ("Windows Kernel
  Information Disclosure Vulnerability") and names the operating system only in the document's
  ProductTree, which each entry points into through its ProductStatuses; the keyword was matched
  against the title and the notes alone. On the October 2026 document, which lists 1,057 entries
  affecting a Windows 11 product (KB5127648, its cumulative update, was installed on the machine
  that ran the scan), `windows 11` and `windows 10` found 0 and `windows server` 4. An entry is now
  also kept when the keyword names, as a word, one of the products it lists as Known Affected:
  1,057, 980 and 1,099 on the same document, in the same time. The September fixture had no
  ProductTree; the tests read a recorded excerpt of October's with its product names.
- **Without `VULDB_API_KEY` no scan could end in an all-clear.** VulDB answers only with a key, and
  without it the collector refused every target: one "results … are incomplete" line per target,
  "VulDB answered for none of the N targets scanned" at the end, and never "no CVEs found", which
  needs every source to have answered; over HTTP the refusal sat in `errors` of every scan. A
  fixture in conftest.py replaced the VulDB collector with one returning nothing in every test, so
  the suite never saw it. A source nobody configured is now not queried, by the CLI or the API, and
  a scan says once that VulDB was not asked and how to add it; the fixture now only removes the key
  from the environment. With the key set, nothing changes.

- **On a pull request, Security Posture called live exceptions unused.** CodeQL reports only what
  the change introduces on a pull request ref, so when it reported anything, an exception for a
  finding still open on main in an untouched file matched nothing and failed the gate
  (cookieradar #37, 2026-10-12). main's open alerts now count as history the record may match,
  like the closed ones; blocking is still decided on the pull request's own alerts. Simulated on
  #37's real alerts: the false "unused" goes, the real new alert stays.
- **main was red after VulDB arrived.** Quality failed on an import placed after code in
  `cli.py` (ruff E402, I001), and Security Posture on a high CodeQL alert in a test that
  checked the record URL with a substring test; the test now compares the host.
- **The VulDB search term was not encoded.** The body was `f"search={keyword}&details=1"`, so a
  software name with `&`, `=` or a space was cut or added parameters. It is form-encoded now.
- **The NIS2 document said VulDB is contacted on every `scan`.** It is contacted only when
  `VULDB_API_KEY` is set; the collector refuses before any request otherwise.
- **Security Posture judged every pull request by main's alerts.** It listed the alerts without
  a `ref`, so GitHub answered for main, and its wait compared the scanners' runs with the merge
  commit, which none of them carries: on mailradar #39 it waited two seconds. It now waits for
  the runs of the branch head, Bandit included, and reads the open alerts of `refs/pull/N/merge`;
  the closed ones come from that ref and from main, so an exception main holds as settled is not
  called unused on a ref with no history. Checked against a recent pull request of each Radar
  with the real tool: the same verdict as main in all six.
- **The texts of the law arrived in clear.** Cellar answers its https:// URL with a 303 to an
  http:// one (recorded on 2026-10-11 for the GDPR), and `fetch_html` followed it, so the act
  travelled without TLS and the SHA-256 printed beside a citation described bytes nothing had
  protected. Redirects are now followed by hand and a hop to http:// is taken over https://,
  which serves the same document byte for byte; if that fails, the fallback to EUR-Lex applies.
  Checked live: the GDPR came back whole over two HTTPS requests. The test replays Cellar's
  recorded 303.
- **The release evidence describes what ships, and says when a scan saw nothing.** The
  source SBOM listed the build venv's own pip, which the image removes, and, the version
  being dynamic, named the package without a version: both are fixed, and a tag that
  disagrees with the installed version is refused. An empty `trivy-fs` report, as at a tag
  with no lockfile, is now called what it is in the note and in the document. CodSpeed is
  listed among the checks of question 5.
- **The licence gate had never refused anything.** `pip-licenses --fail-on="GPL;AGPL;LGPL"`
  compares whole licence strings, and no package declares just "GPL": they declare "GNU
  Lesser General Public License v2 or later (LGPLv2+)" and the like. Measured on 2026-10-11
  with chardet 5.2.0 installed: exit 0 without `--partial-match`, exit 1 with it. The flag is
  there now; PatchRadar's own runtime dependencies pass it.
- **The weekly mutation run stopped before trying a mutant.** On 2026-10-10 mutmut's copy
  lacked README.md and LICENSE, which `tests/test_declared_files.py` looks for because the
  Dockerfile copies them; they are in `also_copy` now, with `docs/` and `SECURITY.md` for the
  new tests.

---

### Changed

- **`SECURITY-EXCEPTIONS.toml`: the settled entries that stay now say why.** Docker Scout and Snyk
  stopped reporting the gcc-14 advisories (CVE-2026-102010 and CVE-2026-95619, and their Snyk ids)
  on 2026-10-07 and 2026-10-08, so the gate lists them as settled. `patchradar debian` on 2026-10-15
  still reports gcc-14 no-dsa in trixie at 14.2.0-19, with the fix only in sid, so the package is
  still unfixed and only the reporting changed. The entries are kept, and each now records when the
  scanner fell silent and what Debian said, as this file's CVE-2026-82560 entry already did.
  Deleting a flaw that is demonstrably present because a scanner fell silent is the one direction
  the file must not drift in.

- **The NIS2 document describes the branch rules as they are since 2026-10-12.** The ruleset on
  main lost the owner's bypass and requires a pull request for every change, the version bump
  included; the document said the maintainer could bypass the rules, that no rule required a pull request and that release commits went straight to main. A test holds the new
  wording and refuses the old.
- **The release goes through a pull request.** main now takes pull requests only, the owner
  included, after a cloud session pushed straight to it with the owner's account.
  `bump_version.py` commits the bump on `release/<version>`, pushes that branch and opens its
  pull request with auto-merge; `release.py` pushes nothing, checks that the local main is the
  remote's, and creates the GitHub release on that exact commit (`--target`).

## [2026.46] — 2026-10-10

### Fixed

- **A keyword is a word of the product name in every source, not a substring.** Found
  on 2026-10-09 by running the real stack against the live sources with `git` — the
  command-line tool — on the watchlist. CISA KEV returned nine entries, one of them
  Git's: the other eight were GitLab, Gitea, reviewdog and two GitHub Actions, and
  their exploited CVEs sat above every real finding in the scan. MSRC returned 109
  entries of the September 2026 document, not one of them Git's — 107 said "GitHub",
  the rest "legitimate", "digital", "logitech-hidpp" and "10-digit".

  The Debian collector had met the same defect ("python-digitalocean" for git) and
  matched whole words since; KEV and MSRC still matched substrings, so one scan
  applied two rules and the reader could not tell which rows were which. The three
  sources now share one rule, `names.keyword_pattern`: the keyword has to start the
  text or follow a separator, and may be followed by anything but a letter — so
  "log4j" still finds Log4j2, "7-zip" finds 7-Zip and "python" finds python3.13.
  Counted on the same September document, nothing legitimate is lost: curl 9 and 9
  (its advisories name curl only in a note), openssl 18 and 18, nginx 3 and 3.

  The fixtures are recorded from the live catalogue (2026.10.08) and the live
  September document, with a `_derived` key saying what was kept.

- **`patchradar debian` reads the tracker's `fixed_version: "0"` as "never affected", not as
  "fixed in version 0".** Asked on 2026-10-09 about CVE-2026-90439, which a real scan had
  found for nginx, it answered *fixed here: 0 — Debian fixed it in nginx 0 for trixie:
  rebuild and republish*. There is no nginx 0 and nothing to rebuild: the tracker writes
  that value, with status resolved, for a release whose package was never vulnerable — the
  `<not-affected>` of its data files — and 5,723 trixie entries of that day's dump carry it.
  It is now its own position, `not-affected`, with its own next step (none), and a "0" in
  another suite is no longer listed as a fix to ask for.

  The same answer named a second package, `openssh-gssapi`, as *untracked — the tracker says
  nothing about it*. The tracker lists that CVE for it in sid and forky; what it has no entry
  for is trixie, because the package is not there. The standing stays `untracked` — silence
  about a release is not "not affected" — but the sentence now says which releases the
  tracker does list, so "not in this release" reads differently from "not triaged".

  The fixture is the dump's own three entries, verbatim, with a `_derived` key saying so.

- **MSRC answers for the days asked, not for the whole months they touch.** Seen on
  2026-10-09 with `patchradar scan --days 30`: sixteen SharePoint CVEs from MSRC, every
  one released on Patch Tuesday, 2026-09-08 — thirty-one days earlier — while NVD, asked
  for the same 30 days, answered one. The collector fetched the monthly documents that
  overlap the window and kept everything in them, so the two sources disagreed about what
  "30 days" meant in the same table, and `--days 7` on the 9th would have reported the same
  Patch Tuesday had the next document not existed yet. Each entry is now held to the window
  by the date of its first revision; an entry with no usable date is kept rather than
  dropped for a formatting oddity. The hand-built MSRC payloads in the suite are dated
  today for the same reason, since their tests are about failing months and malformed
  fields, not about dates.

- **One download per MSRC month per scan, not one per watched product.** Measured on
  2026-10-09: the September 2026 CVRF document is 20,492,679 bytes, and a 30-day scan over a
  ten-entry watchlist fetched it ten times, plus October's ten times — some 210 MB for two
  documents that do not change between one keyword and the next. The Debian tracker and the
  KEV catalogue were already downloaded once and filtered in memory; MSRC was the one source
  still paying per keyword. A document is now cached for an hour like the other two. A month
  MSRC has no document for yet (404) is not cached, and a failed download never is, so one
  outage does not poison the scan for every keyword after it.

- **NVD's rate limit is paced across keywords, not only inside one.** The collector paced
  the requests of one `fetch_cves` call — a two-year window makes seven — but a watchlist
  scan makes one call per keyword and nothing waited between two calls, so ten keywords with
  a 30-day window sent ten requests as fast as NVD answered them, against five per rolling
  thirty seconds. README promised the opposite. Measured on 2026-10-09 the scan got away
  with it, at ten keywords in 100 seconds, only because each keyword also downloaded 20 MB
  from MSRC in between; with that download cached, the sixth keyword would have met the
  first 403. The moment of the last request is now kept in the module, and a call that
  starts inside the interval waits for what is left of it. A single keyword with `--days 7`
  is exactly as fast as it was.

- **The CVE detail in the web UI labels its links by the source that supplied them.** Seen
  on 2026-10-09: Heartbleed (CVE-2014-0160), found through CISA KEV alone, opened a modal
  whose only link to its URL — the KEV catalogue — read *View on NVD*, followed by a *View
  on MSRC* link to a page MSRC does not have. Every URL got the NVD label, wherever it
  pointed, and every CVE got the MSRC link, whatever found it. The label is now the source
  the row came from; NVD has a page for every CVE, so that link stays under its own name;
  MSRC's appears only when MSRC was among the sources.

- **`scripts/import-winget.ps1` works against a server that has a key, and posts UTF-8.**
  Run on 2026-10-09 against the published image started with `PATCHRADAR_API_KEY` set, it
  ended in *There was an error parsing the body*: Windows PowerShell 5.1 posted the string
  body in the console's code page, and one of the 109 names, "hwinfo® 64", is not valid
  UTF-8 in cp1252, so the server refused the whole body before reading a name — and before
  the 401 the script would have met next, since it sent no `X-API-Key` at all. It now posts
  UTF-8 bytes, takes `-ApiKey` (from `PATCHRADAR_API_KEY` by default), keeps a single name a
  list, says how many names the server rejected, and takes `-InputFile` for a list taken on
  another machine. Tested by running the real script against a real HTTP server in the
  suite, where PowerShell is installed: on the same list it added 49, found 23 already
  there and had 37 rejected by the name rule.

---

## [2026.45] — 2026-10-08

### Added

- **The files the build is told to include are checked to be there.** apkradar lost its
  `LICENSE` out of the working tree on 2026-10-04 and the loss reached `main`: pyproject
  names the file, so `python -m build` failed with `License file does not exist: LICENSE`,
  and the PyPI publish and the image went down with it. cookieradar lost its own a few
  hours later, during a run of the suite. Neither suite noticed, because neither looked.

  What removes them is still not known, and these cases do not explain it. They stop it
  reaching a commit, which is the part that can be fixed without knowing.

  The expectation is read out of the declarations rather than written down as `LICENSE`,
  because the five Radar do not declare it the same way: patchradar states its licence as
  text and only its Dockerfile names the file, the other four name it in pyproject, and of
  those apkradar and mailradar do not copy it into the image. So two cases — every file
  pyproject names, and every path the Dockerfile copies — and between them each repository
  is covered, three of them twice.

  Checked by moving the file aside in all five: it fails where it should and passes where
  the declaration genuinely does not name it, and pointing pyproject at a file that is not
  there fails too.

### Changed

- **The race with PyPI is closed rather than narrowed: the released image no longer
  asks the index.** `docker.yml` installed `patchradar==<the new version>` from PyPI
  while `publish.yml` was still uploading it. A fixed `sleep 60` lost that race
  (2026.9.4); polling the index narrowed it; apkradar lost it anyway on 2026-10-03,
  **fifteen seconds after** the poll had reported the version available, because the
  poll runs on the runner and the multi-platform build resolves the index again, per
  platform, from whichever edge answers. A bounded margin narrowed it further and still
  did not close it, because nothing that waits can. Not asking does.

  Three things follow, and none of them is obvious.

  - **What builds that branch?** Not `docker.yml`: it publishes as it builds, `:latest`
    included, so running it *is* a release and it cannot be used to find out whether the
    image builds. `docker-build-check.yml` exists for that and was reachable **by hand
    only** — so in practice nothing built these images between releases, and the first
    attempt at a build was the one that published it. It now runs on every push and
    pull request, which is what makes the rest of this safe rather than merely tidier.
  - **A rebuild has to stand on its own tag.** `docker.yml` can be dispatched with the
    version of an already published release. While the image installed that version from
    the index, where the job stood in the tree did not matter; built from the checkout it
    decides everything, and left on the default branch a rebuild would have tagged
    `main`'s code with an old release's number.
  - **That the file on PyPI installs** was proved by accident, by the image installing
    it. `publish.yml` now says it on purpose, after the upload, where a slow index delays
    a check instead of failing a build that had nothing to do with it — and with no
    margin, because there is one resolver there and a wait that buys nothing is what this
    change is about.

  The guarantee that nothing is ever compiled survives the move: the `pypi` branch
  passed `--only-binary :all:`, and the `local` branch now builds this package's wheel —
  it has to, it is a source tree — then installs it under the same restriction. That
  matters because the image is built for `linux/amd64` and `linux/arm64`: a dependency
  with no aarch64 wheel would be compiled under QEMU emulation, which in a release means
  tens of minutes or an out-of-memory, arriving as a surprise the first time some
  dependency stops shipping one.

  Seven mutations hold all of it, and all seven fail.

- **`bump_version.py` runs the suite after the bump, and refuses before committing.**
  The script writes the new version as its first act, so a suite run *before* a
  release cannot see what the bump breaks. apkradar met that twice in two days —
  2026.42 on 2026-10-03 and 2026.43 on 2026-10-04, both times the test that holds
  the version its README was captured with, both times in CI on `main` with the tag
  already pushed, both fixed by hand afterwards. patchradar has the same shape of
  test and had the same gap; `release.sh` in the other three Radar got the same gate.

  Between writing the version and committing it, not after: a refusal leaves
  `pyproject.toml` and the package `__init__` modified and nothing else touched,
  which is what somebody needs to see, and `git checkout` on both undoes the bump.
  A gate after the commit would have to undo a commit. A repository with no `tests/`
  is not held up by a suite it does not have.

  Six cases hold it. Four exercise the check itself; two drive `main()` with its two
  prompts answered, because with only the first four, removing the call from `main()`
  altogether left every one of them green — the gate was present and nothing measured
  that it was wired in. Those two were checked against three mutations: the call
  removed, the refusal weakened to `exit 0`, and the gate moved above the write
  (where it would pass on the old version and tell nobody anything).

### Removed

- **APScheduler is no longer a dependency.** It was declared and never imported:
  nothing in PatchRadar schedules a scan, and the README promised continuous monitoring
  with alerts, which it does not do. The README now says what happens — a
  scan runs when one is started, from the CLI or the web UI, and cron or the Task
  Scheduler is how to run it on a schedule — and the image no longer installs a package
  nothing uses. Building the scheduler would be a feature; this only stops promising it.
- **The product description no longer promises immediacy.** The tagline in
  `pyproject.toml` (so on PyPI), the image's `org.opencontainers.image.description`
  label, `patchradar --help` and the package docstring is now "CVE intelligence for
  your software stack": nothing runs until a scan is started, so the old word in front
  of it described a product this is not. A test sweeps every tracked file for it, the
  released entries of this changelog and Windows Defender's own property name excepted.

### Fixed

- **NVD results are no longer cut at 50 per window.** The collector asked for one page
  of `resultsPerPage=50` and ignored `totalResults`, so a keyword with more CVEs than
  that in a window — "linux", "chrome", "windows" — came back with the first 50 and a
  count that looked complete. Pages are now followed with `startIndex` until
  `totalResults`, at NVD's maximum of 2000 per page, and every page after the first
  request is paced like a window. A page that fails hands back the earlier ones as
  `partial`, and an empty page before the stated total is reported, not taken as the end.
- **A CVE that concerns two watched products belongs to both.** `cves.id` was the only
  key, so a CVE found for openssl and then for nginx stayed openssl's: invisible under
  nginx, and deleted when openssl was removed although nginx was still watched. The
  links now live in a `cve_software` table, filled from the existing rows by `init_db`
  — an existing database keeps every row and gains the table, nothing is rebuilt — and
  removing a product deletes a CVE only when no other product is linked to it.
  `/api/stats` counts a shared CVE once in the total and once per product.
- **`/api/scan` counts each CVE once.** It added up what every source returned, so a CVE
  from NVD and CISA KEV was two, and the HTTP scan and `patchradar scan` gave different
  totals for one machine. It now merges by CVE first, as the CLI does.
- **Adjacent NVD windows no longer ask for the same day twice.** A request covers whole
  days, and the window after another started on the day the previous one ended.
- **Debian CVEs are no longer "published" at scan time.** The tracker states no date and
  the collector used `now()`, which put a 2014 CVE at the top of every newest-first list.
  The date is now left empty, as it is for any source that does not state one.
- **The Debian match is on words of the package name, not substrings.** "git" no longer
  collects python-digitalocean's CVEs, nor "ssh" those of libssh; "python" still finds
  python3.13.
- **Versions compare across component counts within a scheme, and OpenSSL's lettered
  releases compare at all.** `8.9` against a fix in `8.9.6.4`, and `1.1.1t` against a fix
  in `1.1.1u`, both answered "not affected". Versions sharing a major number are now
  padded and compared, and a trailing lower-case letter orders as OpenSSL released them;
  other suffixes (`-rc1`, `b1`) are still not compared, as before.
- **`patchradar add` validates and normalises like the API.** `add "  Proxmox  "` stored
  the spaces, beside the `proxmox` the API stores, and a multi-line name was accepted. The
  rule moved to `patchradar.names` so the CLI can share it without importing the web app.
- **Smaller ones.** CISA KEV entries without a `cveID` are dropped like NVD's and MSRC's;
  `patchradar debian cve-2026-1234` finds the CVE in lower case; `scan --days 0` is a
  usage error instead of a `ValueError` traceback; `scan --days` beyond 90 says that MSRC
  stops at 90; `DELETE /api/watchlist/{name}` strips the name as adding does; a CVE that
  cannot be stored is logged instead of vanishing; an invalid `PATCHRADAR_SCAN_TIMEOUT`
  falls back to the default with a warning instead of stopping the server from starting
  (or, at `0`, timing out every scan); NVD's own CVSS metric (`Primary`) is preferred to
  the CNA's whatever their order in the payload.
- **Shell scripts are checked out with LF everywhere.** With `core.autocrlf` on Windows
  `wait_for_pypi.sh` came out with CRLF and the suite's seven cases for it failed there,
  together with `bash` resolving to WSL's launcher; `.gitattributes` and the test's own
  choice of bash fix both.
- **The PyPI wait allows a margin once the index answers.** apkradar's Docker build
  failed on 2026-10-03 with `No matching distribution found` **fifteen seconds after**
  the wait had reported the version available — 16:31:21 against 16:31:36. The poll is
  not wrong and not enough: it establishes that the file is reachable from the runner,
  while the build container, multi-platform through buildx, resolves the index again
  and can reach an edge still serving the old one.

  This is not the `sleep 60` that stood in that step before polling and lost the race
  twice. That was a guess about how long publishing takes, made before knowing
  anything; this waits for the fact first and then allows a bounded margin for it to
  propagate, and says so in the log when it uses one.

  It narrows the window; it does not close it. What closes it is not asking the index
  during the build at all — which is what exeradar's Dockerfile already does, with
  `pip install /app/src`, and why exeradar has no wait script and did not hit this.
  cookieradar and patchradar are one word from that (`_SOURCE=local`); apkradar and
  mailradar would need the build argument added. That is the follow-up.

  Three cases hold the margin, and they were needed twice over. The two cases that
  already drove this script pass the retry interval as zero so they stay fast, and the
  new default made every success wait 45 seconds past their timeout — so the suite was
  red in all four repositories until those two were told to ask for no grace. Telling
  them that alone would have left the margin itself unmeasured, which is the shape of
  defect this script was written to fix in the first place. So: one case times a
  two-second grace and checks the log says why it waited, one checks that no grace
  waits for nothing and claims nothing, and one measures the *default* without the
  suite paying 45 seconds for it — started with no grace argument, the script must
  still be running three seconds after the index answered. All four ways of undoing
  the margin were checked against them: the default set to zero, the wait removed
  while the log still claims it, the log removed while the wait still happens, and the
  guard removed so zero waits anyway.

### Security

- **Cross-site writes are refused.** With no `PATCHRADAR_API_KEY` — the default — any web
  page the user visited could `POST` to `localhost:8000/api/watchlist/<x>` or
  `/api/scan`: a request with no body needs no CORS preflight, so the browser sent it and
  only hid the answer. Every write endpoint now refuses, with 403, a request whose
  `Sec-Fetch-Site` is not `same-origin` or, from a browser that does not send that header,
  whose `Origin` is not the server's own. The bundled UI is same-origin and unaffected,
  and so are clients that are not browsers (curl, scripts), which send neither header.
- **`docker-compose.yml` publishes the port on 127.0.0.1.** `"8000:8000"` exposed the
  unauthenticated API to the whole network. The compose file also passes
  `PATCHRADAR_API_KEY` and `NVD_API_KEY` through from `.env`, and `.env.example`, which was
  empty, documents both.
- **A non-ASCII `X-API-Key` is a 401, not a 500.** `hmac.compare_digest` raises on two
  `str` when either holds a non-ASCII character; the key is now compared as bytes.

---

## [2026.44] — 2026-10-04

### Added

- **`patchradar collector` hands over the PowerShell collector, because
  `pip install` could not.** The machine worth surveying is by definition the one
  without a checkout: no git, no development folder, often no Python until you put
  it there. The collector lived in `tools/inventory.ps1` and reached the sdist and
  not the wheel — checked against the published 2026.43 on 2026-10-04, **29 files
  in the wheel and not one `.ps1`** — so `pip install patchradar` gave you the half
  that reads a snapshot and not the half that takes one, while the README said "run
  it by hand, from the checkout".

  The script moved to `src/patchradar/data/inventory.ps1`, so it travels with the
  package: the rebuilt wheel carries it, byte-identical to the source, at
  `patchradar/data/inventory.ps1`.

  It writes a file rather than printing, and that is not a preference. Windows
  PowerShell 5.1 encodes `>` as UTF-16LE, so `patchradar collector > inventory.ps1`
  would produce a file PowerShell itself cannot parse — on the one platform the
  script exists for. `--stdout` is there for a shell that does not do that.

  It refuses to overwrite without `--force`: the file it writes is the one an
  operator is about to run elevated on a machine under diagnosis, which is not a
  thing to replace quietly. And it prints the three steps a clean machine needs and
  the script does not provide — `Unblock-File`, the execution policy, and
  administrator rights, without which the driver store and the event log come back
  empty, and those are the two sources that resolved both real cases.

  `tests/test_inventory_collector.py` now reads the collector through
  `importlib.resources`, the same way the command does, so the contract that it
  writes every field `inventory.py` reads is about the file an operator is handed —
  by construction rather than by a test asserting two paths agree.

---

## [2026.43] — 2026-10-03

### Changed

- **The CI runners are pinned to `ubuntu-26.04`, and the benchmarks job is pinned
  to `ubuntu-24.04` because CodSpeed cannot run on 26.04.** `ubuntu-latest` was
  Ubuntu 24.04 — read off a live run on 2026-10-02, image `ubuntu24/20260927.320` —
  and GitHub moves that label on its own schedule, so the choice was between finding
  out what breaks on a branch or finding out later on `main` at a moment nobody
  picked.

  Something did break, which is the whole value of having asked: `CodSpeedHQ/action`
  v5 fails on 26.04 with `##[error]Unsupported system`. `mode: simulation` was
  already set and the action was pinned, so it is the image and nothing else. Every
  one of the five Radar runs CodSpeed, so every one of them would have broken the
  same way the day the label moved by itself.

  That job is pinned to **24.04 rather than left on `ubuntu-latest`**: left there it
  keeps working right up to the day the label moves and then fails on `main`. 24.04
  is supported until April 2029, and a comment beside it says to try 26.04 again now
  and then, because nothing here will notice when CodSpeed adds support.

  The risk surface was measured before anything changed — no `apt-get` and no `sudo`
  in any workflow, Python from `actions/setup-python` at explicit versions, no
  `container:` or `services:` jobs — and the Docker path was checked on its own by
  dispatching `docker-build-check.yml` against the branch, which succeeded on image
  `ubuntu26/20260927.149`.

  What pinning costs: nothing bumps it for you. Dependabot updates action versions,
  not `runs-on`.

- **A published exploit now moves a row: the new `reported` rank, between `scored`
  and `likely`.** The open question was where CVSS v4.0's `E:A` belonged against
  CISA KEV and FIRST's EPSS. Asked of NVD on 2026-10-02, the answer was "nowhere",
  and the counting found the metric that did have somewhere to go:

  | asked | v4.0 metrics | `E:X` | `E:P` | `E:A` |
  |---|---:|---:|---:|---:|
  | 2000 CVEs published 2026-09-01 → 10-01 | 759 | 607 | **152** | **0** |
  | all 1733 CVEs in CISA KEV | 98 | 86 | 0 | **12** |

  Every `E:A` NVD holds is on a CVE already in KEV, where `priority` returns a
  higher rank before it reads the maturity field at all — so a tier for `E:A` would
  be a tier nothing can reach, which is machinery and not a ranking. `E:P` is the
  one with rows of its own: 152 in a single month, most of them nowhere near KEV,
  and until now it moved none of them. Two CVEs at 9.8 with EPSS below the
  threshold ranked identically while one of them had a published exploit, and that
  one should be patched first.

  The tier sits **after** EPSS and **before** the bare score. After, because a
  forecast of exploitation within thirty days says more than a published exploit
  and nothing else — EPSS is trained on exploitation that happened. Before, because
  breaking the tie the bare score leaves is the whole point.

  Its label is **`reported`** and not `poc`, and its colour is cyan rather than
  another shade of yellow, for the same reason: what puts a row here is a claim by
  whoever scored the CVE. KEV is CISA's observation, EPSS is FIRST's forecast, and
  the one word and the one colour a reader takes in before any of the prose have to
  keep the three apart.

  `E:U` still promotes nothing — "the provider looked and saw nothing" is
  information, and what it says is that there is nothing to promote — and it stays
  distinct from the field being absent. `E:A` without KEV, the case the data does
  not contain, is ranked *with* `E:P` rather than above it: nothing measured gives a
  position to calibrate a higher tier against, and its own sentence in the reason
  says what the rank number cannot.

  `RANK_EPSS`, `RANK_KEV` and `RANK_KEV_RANSOMWARE` all shift up by one. Nothing
  outside `priority.py` compares a rank to a literal — `cli.PRIORITY_STYLES` and
  `RANK_LABELS` are keyed on the constants, and `tests/test_priority.py` already
  held that both cover every rank, which is what would have caught a half-finished
  version of this.

- **ruff now lints `tools/` as well, because it never did.** Every one of the five
  Radar lints its package and its tests and stops there, which left
  `tools/security_exceptions.py` outside the check — the script that refuses a build
  over an unexplained alert had never been seen by the linter that gates the build.
  Found on 2026-10-02 by running ruff over the whole tree by hand while working on
  something else, which is not a way of finding things that scales.

- **`scripts/` is linted too, and had eight findings waiting.** Two unsorted import
  blocks and six f-strings with no placeholders, in `scripts/release.py` and
  `scripts/bump_version.py`, dating from 2026-08-16 and 2026-09-17 — checked with
  `git blame`, because the first guess was that this morning's encoding change had
  introduced them and it had not. All eight are mechanical and ruff's own fix was
  taken; `tests/test_release_script_encoding.py` and `tests/test_ci_scripts.py`
  still pass, which is what makes that safe to say.

### Removed

- **Five settled entries out of `SECURITY-EXCEPTIONS.toml`; `CVE-2026-82560` kept
  on purpose.** `CVE-2026-57585` and `GHSA-6v7p-g79w-8964` (one msgpack copy under
  two ids), `CVE-2025-47273`, `CVE-2026-24049` and `CVE-2026-23949` were all copies
  vendored inside pip and setuptools in the published image, which no pin could
  reach. The Dockerfile removed the build tooling from the runtime image on
  2026-09-28 and each entry said it would close when the next image was published.
  It was: GitHub closed all five at **2026-09-30T17:25:27Z**, one timestamp, and
  Docker Scout has not mentioned any of them since. Their return would now mean the
  removal regressed, and `tests/docker/inspect.sh` — which is what proved the
  absence inside the built image on 2026-09-29 — is the only thing left watching
  for that.

  `CVE-2026-82560` stays, and the reason is not how long it has been quiet: it went
  quiet *earlier* than the five, at 2026-09-29T15:26:56Z, on its own and with
  nothing done to the image. `patchradar debian CVE-2026-82560` on 2026-10-02 still
  reports perl no-dsa in trixie at `5.40.1-6+deb13u1`, no fix in any suite, Debian
  bug 1148455. perl-base is still installed and still unfixed; only the reporting
  changed, and Docker Scout has already changed its mind about this exact id once —
  which is why the gate reads closed alerts at all. Deleting a flaw that is
  demonstrably present because a scanner fell silent is the one direction this file
  must not drift in, so the entry now says that.

  Sixteen entries down to eleven. Checked by running `tools/security_exceptions.py`
  against this repository's live open and closed alerts rather than by inference:
  exit 0, with `CVE-2026-82560` the one settled entry it names. The same decision
  was taken in exeradar, apkradar and cookieradar the same day.

### Added

- **The gate reads FIRST's forecast on the CVEs it already holds.** EPSS is indexed
  by CVE, and the question was where to put it outside patchradar's scan. Measured
  on 2026-10-02: exeradar carries no CVE ids at all, and apkradar, mailradar and
  cookieradar one incidental mention each — so there was nothing to attach a
  forecast to, and building a CVE surface in order to justify one would have been
  the wrong way round.

  One surface already exists in all five, and it is the one we have spent two days
  feeding: `SECURITY-EXCEPTIONS.toml` and the code-scanning alerts it answers.
  Docker Scout names its alerts by CVE, so the record holds CVE ids with a written
  reason and a review date against each — and a forecast is the one thing those
  records lacked. "No fix in any suite", accepted until December, is comfortable at
  an EPSS of 0.1% and is something else at 40%.

  Run against this repository's live alerts the moment it was written:

  ```
  8 accepted finding(s), with FIRST's forecast:
    CVE-2025-47273   (EPSS 1.5%, p74)
    CVE-2026-82560   (EPSS 0.6%, p48)
    CVE-2026-85091   (EPSS 0.6%, p46)
    CVE-2026-95619   (EPSS 0.4%, p27)
    CVE-2026-102010  (EPSS 0.2%, p14)
  ```

  Every acceptance in the record is under 2%, the highest being setuptools'
  CVE-2025-47273 at 1.5% and the 74th percentile. That is the reassurance the
  record needed, and it is now measured rather than assumed.

  Three rules, each with a test:

  - **The forecast changes no verdict.** The gate fails on a blocking alert with no
    entry and on an entry past its date, and on nothing else. A 90% probability on
    something accepted with a reason is not a third failure mode — it is a reason
    to re-read the entry. `exit_code` takes the forecasts and ignores them, so the
    signature says they were available and did not enter the decision.
  - **Only ids that are CVE ids are looked up.** `SNYK-DEBIAN13-GCC14-20386241` is
    CVE-2026-95619, and its description says so in prose; reading the id is reading
    what the scanner stated, and reading the description is guessing. A forecast
    attached to the wrong flaw is worse than none.
  - **An absent score is absent.** FIRST not scoring a CVE prints "not scored by
    FIRST", never 0.0% — the floor of the scale is a real reading that tens of
    thousands of CVEs sit on. FIRST unreachable prints nothing at all and the
    report is the one this script produced before EPSS existed: `urllib` with a ten
    second timeout, every failure mapping to `{}`, because this runs on a bare
    checkout in a workflow that installs nothing.

  The accepted findings are listed on a **passing** run, worst first, because that
  is where somebody decides whether to renew a date and nothing else prompts it.
  That block exists because the first version printed forecasts only beside lines
  the verdict already had — and a passing verdict has one line.

- **CVSS v4.0 has a scale, and the threat metric inside it is read.**
  `severity_for(score, "4.0")` answered UNKNOWN, with a comment saying the honest
  answer was that rather than "I will use the v3 one, which looks similar". That
  was right while nobody had read the specification: FIRST publishes a qualitative
  scale for v4.0 and its boundaries are the same as v3's, so the table is written
  out now **because the standard says so** and not because the numbers resemble
  each other.

  Comparability does not follow. A 6.8 under v4.0 and a 6.8 under v3.1 are
  different measurements that land in the same band, the way a 10.0 under v2 and
  under v3 are different measurements that do not — so the module's rule stands:
  never a label without its version, never an ordering by label.
  `test_v2_still_disagrees_with_v4_where_the_bands_differ` keeps that visible at
  9.5, which is CRITICAL on v4 and HIGH on v2.

  Measured against NVD on 2026-10-02, 200 CVEs published in the preceding week:

  | block | records |
  |---|---|
  | `cvssMetricV31` | 104 |
  | `cvssMetricV40` | 24 |
  | `cvssMetricV2` | 6 |

  So v4.0 is already 12% of recent records. Two things about that block differ
  from v3.1: `baseSeverity` sits inside `cvssData` rather than on the entry, and
  the vector carries `E:` — `exploitMaturity`, FIRST's own statement about whether
  exploitation has been seen. The scan was discarding it.

  It is carried now, as `cvss_exploit_maturity`, and said in the reason: *the
  provider reports it attacked (CVSS v4.0 E:A)*. **It does not move the rank.**
  KEV is CISA's observation and EPSS is FIRST's forecast; where a provider's own
  "attacked" belongs against those is a decision, not a parse, and
  `test_priority_is_not_moved_by_the_threat_metric` is what would notice a quiet
  promotion.

  `E:X` leaves the field off the record entirely. `E:U` does not: "the provider
  looked and saw nothing" is information, and it is not the same as the provider
  saying nothing at all. Measured by mutation — making an undefined metric read as
  UNREPORTED fails five tests — because that collapse is the one this whole tool is
  built to avoid. v3.1's `E:` vocabulary (U/P/F/H) is refused rather than
  translated: the letters overlap in form and not in meaning, and the vector's
  prefix says which version is speaking.


- **FIRST EPSS, as a rank between CVSS and KEV.** 2026.41 made the scan read
  CISA KEV, which answers "is this being exploited" — but KEV is 1,726 entries
  and a record of the past, so every CVE not on it was still ordered by severity
  alone. EPSS is the probability FIRST assigns to a CVE being exploited in the
  next 30 days, and it is the measure a patch window is actually scheduled
  against: a 9.8 nobody is going to touch now sorts under a 5.0 that is about to
  go. `priority.RANK_EPSS` sits below the two KEV ranks and above `RANK_SCORED`,
  at a threshold of 10% — the distribution is heavily skewed, most scored CVEs
  are under 1%, and a rank triggering there would have covered a third of the
  scan and ordered nothing.

  It is an enrichment and not a collector, which is why it lives in
  `patchradar/epss.py` rather than under `collectors/`: asked about a CVE, FIRST
  returns a probability, so it finds nothing the other four sources had not
  already reported and has no keyword search to offer. `_scan_target` and
  `_scan_one` now merge, then ask FIRST once about the CVEs they found, then
  sort — in that order, which `tests/test_priority_wiring.py` pins: enriching
  after the sort would leave the forecast in the table's reasons while playing
  no part in its order, which is the one failure mode a reader cannot see.

  A CVE FIRST does not score carries no EPSS field at all rather than a zero.
  0.0 is a real reading — the floor of the scale, where tens of thousands of
  CVEs sit — and would be indistinguishable from a CVE published yesterday that
  the model has not scored. For the same reason a percentile outside [0, 1] is
  refused rather than clamped: clamped to 1.0 it would put the row at the top of
  the scan on the strength of a parse error. A failed lookup leaves the scan
  complete and says the ranking is poorer, and is not cached, so one outage does
  not cost the forecast for the whole TTL.

- **`cves.epss_score` and `cves.epss_percentile`.** Both nullable and without a
  default, so a CVE stored before EPSS existed does not acquire a reading of
  zero. `init_db` migrates an existing database with `ALTER TABLE` — the
  `CREATE TABLE` is `IF NOT EXISTS` and does nothing to one that already exists —
  and `save_cve` refreshes the pair on a row it already holds while leaving every
  other column alone: FIRST re-runs the model daily, so a probability is a
  reading taken on a date rather than a fact about the CVE, and `COALESCE` keeps
  a scan that could not reach FIRST from erasing yesterday's with NULL.

### Fixed

- **Mutation testing runs again: `also_copy` in `[tool.mutmut]`.** The Saturday
  run died in all five Radar on 2026-10-03, before a single mutant was tried, and
  the cause was the same one each time with a different victim — here, `tests/test_bump_version.py` could not import `bump_version` from `scripts/`.

  mutmut copies `source_paths` into `mutants/` and runs the suite from there,
  adding only `tests/`, `test/`, `setup.cfg`, `pyproject.toml` and `uv.lock` of its
  own accord. So every test that imports from `tools/` or `scripts/`, or reads a
  file at the repository root, found nothing — and since the stats phase runs the
  suite rather than merely collecting it, one such test killed the whole run.

  The list was verified rather than guessed. mutmut 3.8 refuses to run on Windows,
  so the `mutants/` tree was rebuilt by hand from mutmut's own copy rules —
  `configuration.py:184` and `utils/file_utils.py:66` — and the suite run inside it
  until it passed: **1636 passed, 4 skipped**.

  This is *not* the previous day's move to `ubuntu-26.04`: the failures are
  Python-level, inside a copied tree, and patchradar's instance dates from
  2026-09-26. The weekly cron is only what surfaced them all at once — the first
  firing since the tests that trip it were written.

- **The image Snyk scans has a fixed tag, so code scanning keeps one
  configuration for it.** It was built as `snyk-scan:${GITHUB_SHA}`, and Snyk
  Container writes its own automation id into the SARIF from the image reference it
  scanned — overriding the `category:` given to `upload-sarif`. So every commit
  minted a new code-scanning configuration that nothing could ever find again, and a
  pull request was told *"configurations present on refs/heads/main were not
  found"* and could no longer be shown which alerts it had introduced.

  Measured on 2026-10-02 in apkradar, which had reached **32** of them and whose
  pull request #16 could not be diffed. This repository shows one, because its image
  does not carry the extra target Snyk names the image in. The tag is the same in
  all five, so the fix is too: the defect is there whether or not it has surfaced.

- **`number != number` is gone from the EPSS parsers.** Both `epss.py` and
  `priority.py` refused a NaN with an explicit identical-sides comparison, and
  SonarCloud reads that as a bug (`python:S1764`) — which is what turned main red
  after the EPSS merge, on `new_reliability_rating`, with coverage at 94.8% and
  every other condition green.

  The clause was redundant, and that was measured rather than assumed — across
  nan, ±inf, −0.5, 1.5 and the values inside the range: every comparison with NaN
  is false, so `0.0 <= number <= 1.0` is already False for it and the range test
  refuses it. Removing it changes no behaviour, which is what the existing tests
  for `"nan"` in `test_epss.py` and `float("nan")` in `test_priority.py` were
  there to prove: green before, green after.

- **CVE-2026-95619 and CVE-2026-102010 are recorded under each scanner's id.** The
  gcc advisories reached this image on 2026-10-01 and 2026-10-02. Snyk and Docker
  Scout give one flaw two ids, and the gate matches by id, so one flaw needs two
  entries — zlib has been in that position since September. CVE-2026-95619 arrived
  between one morning's survey and that afternoon's CI run, which is why it was
  not written earlier: an entry that matches nothing fails the build too, and that
  is deliberate.

  `tests/docker/inspect.sh` now prints the gcc, g++, cpp, libgcc and libstdc++
  packages. The entries say libstdc++6 is what is installed rather than the
  compiler, and that sentence had been asserted and never measured; a flaw in cc1
  needs something to compile, and nothing in this image compiles anything.

- **`patchradar debian` printed two sentences spliced into one.** The clause
  naming where evidence goes was a whole sentence when the tracker recorded no
  Debian bug, and both callers put it after a preposition:

      What moves it is evidence on No Debian bug is recorded; the tracker page is
      https://security-tracker.debian.org/tracker/CVE-2026-102010

  One of the two also lowercased it, bug URL and the word Debian included, in a
  line offered as the address to write to. Read on 2026-09-30 while quoting that
  advice into exeradar's `SECURITY-EXCEPTIONS.toml`, which is where these
  sentences end up: they are the written reason a finding was accepted, and the
  next reviewer reads them rather than the tracker.


- **A test was pinning Rich's output stream for every test that ran after it.**
  `test_the_console_is_flushed_even_when_the_body_raises` saved
  `cli.console.file` and assigned it back, which looks like a restore and is not:
  Rich's `file` is a property that falls back to `sys.stdout` when nothing was
  set, so writing the current value into it fixes that stream for good, and every
  later test rendering through this console wrote to the terminal instead of to
  the CliRunner's buffer. Found on apkradar, where the sibling of this test left
  `tests/test_hash_is_verifiable.py` asserting against an empty `result.output`;
  all four Radar carrying the test had it. It builds a console of its own now and
  monkeypatches it in, and still fails against the pre-2026-09-29 `_status`.

- **The Italian comments are in English** — three section headers in
  `tests/test_kev.py` and the comment inside the subprocess script of
  `tests/test_shutdown_flush.py`.

- **The release tool no longer dies on its own banner.** `patchradar/cli.py` has
  had `enable_utf8_output()` since 2026-09-24, and the two scripts under
  `scripts/` never got it. So the CLI printed its shield fine while the
  documented release path — `python3 scripts/release.py`, step four of
  RELEASING.md — ended in `UnicodeEncodeError: 'charmap' codec can't encode
  character '\U0001f6e1'` on a Windows console, where the code page is cp1252.
  The same applied to `scripts/bump_version.py`.

  Reached on 2026-09-30 while releasing 2026.42 and worked around with
  `PYTHONIOENCODING=utf-8` set by hand. The workaround is the defect: the next
  person on the next machine does not know it, and what fails is the one script
  nobody runs except at release time.

  `scripts/console_encoding.py` now carries the helper for the scripts, which
  deliberately do not import the package's copy — they have to run in a plain
  checkout with nothing installed, and `patchradar.cli` reaches for typer and
  rich at import time. `tests/test_release_script_encoding.py` measures both
  copies against the same cp1252 stream so they cannot drift apart, runs each
  script through its banner under `PYTHONIOENCODING=cp1252` answering "n" at the
  prompt, and asserts that declining changes nothing. Confirmed against the old
  code by mutation: commenting the call out reproduces the original error.

- **Two collector tests stopped depending on today's date.** The MSRC collector
  derives its month list from `datetime.now()`, so `days_back=60` covered three
  months on 2026-09-29 and two on 2026-09-30 — and with two, the third mocked
  response was never requested, so
  `test_msrc_partial_failure_keeps_the_months_that_worked` failed on the calendar
  rather than on a defect. It went red on 2026-09-30 on a suite that had been
  green the evening before, with nothing in the diff to explain it, and would
  have turned CI red on the next push.

  `test_partial_results_are_saved` carried the same latent fault under the
  comment "days=30 always spans at least two months", which is false on the 31st
  of a month: one document is fetched, the mocked failure is never reached, and
  the test would have passed while measuring nothing. Both now pin the month list
  through a fixture and say why. The arithmetic itself is still measured directly,
  against fixed dates, in `tests/test_msrc_months.py`.

- **The PyPI wait has tests.** `.github/scripts/wait_for_pypi.sh` was ported from
  cookieradar for 2026.42 and arrived without any, on a release path where a
  broken wait either blocks a publish or lets the build start too early.
  `tests/test_ci_scripts.py` drives it with a fake pip — first answer, third
  answer, never, called wrong — and pins that the step runs after the version is
  known and before the build, that it is given the version without the tag
  prefix, and that nothing in the workflow goes back to waiting by sleeping.

---

## [2026.42] — 2026-09-28
### Added

- **The exploited ones come first.** 2026.41 put the CISA KEV fact in every
  scan and nothing read it: the report printed what the sources had returned, in
  the order the fan-out happened. `patchradar.priority` now ranks four steps —
  in KEV with known ransomware use, in KEV, scored, unscored — and the report
  leads with the first.

  The measurement this exists for, taken on a real machine on 2026-09-26 across
  695 CVEs: ordering by CVSS put five 10.0 entries on top, **none of them
  exploited**, while the four listed in KEV scored 9.8, 8.8, 8.6 and 7.8. The
  operational question is what is being used against you now, and CVSS does not
  answer it.

  The rank never travels alone. Each row says which catalogue, since when, and
  CISA's remediation date where one is stated — a rank on its own is a number to
  be taken on trust.

- **`patchradar import <snapshot>` — what a machine has, and what could be
  watched.** Reads the JSON an inventory collector writes and reports, per
  product: a vendor source that answers by version, a source whose product has
  to be confirmed by hand, a component updated by whatever installed it, or no
  source by version at all.

  It writes nothing, queries nothing and decides nothing, and that is the point:
  translating what the registry writes into what a vendor API wants cannot be
  deduced from a name. Measured on this corpus, 30% mapped by themselves, and a
  guess let through produced `MX5` → a Juniper router and `Visual C++ 2012` →
  `visual_c++:2008`. So it proposes and a person confirms.

  Registry rows are not products, and the difference is large: on the machine
  measured on 2026-09-27 the 147 entries are **109 products** — 24 rows are one
  Python install, 14 are Visual C++ runtimes, 28 are NVIDIA of which three are
  products and twenty-five are containers and plugins. The largest groups are
  printed, so a product that arrived as 24 rows cannot hide inside a total.

  The result of that first run is worth stating: of 109 products, 2 can be
  answered by version today, 3 need one confirmation each, 32 are components and
  72 have no source that answers by version. On a home machine the vendor route
  covers five products out of 109; a company fleet is a different mix, and this
  command is how to find out before building anything on top.

- **`patchradar.affected` reads the NVD `configurations` nobody was reading.**
  Which versions a CVE affects and where NVD states the fix, with the one
  distinction the honesty of the answer rests on: `versionEndExcluding: X` **is**
  the fixed version, while `versionEndIncluding: X` only names the last affected
  release — deducing "fixed in 8.5.7" from `versionEndIncluding: 8.5.6` would
  publish a number no source ever stated.

  On the real Notepad++ payload: 8.9.5 has five known, all five closed by
  8.9.6.4; 8.5.0 has ten, six closed, and the four left open are open because
  NVD does not say where they were fixed, not because the update is
  insufficient.

  **Not wired into the scan yet, deliberately.** "Fixed in X" is a fact about a
  product, and a keyword scan has neither a CPE nor an installed version to ask
  about; that needs watchlist columns this release does not add. It ships as a
  tested module with the boundary pinned by a test, not as a promise.

- **`patchradar debian <cve>…` — what Debian says, and what that leaves us to
  do.** Every container scanner prints the same line for anything it cannot see a
  fixed version for: *no fix available*. That line covers situations with nothing
  in common, and the difference decides whether waiting is a plan or a way of
  never shipping again.

  The Debian security tracker states the difference in fields the collector was
  reading past — `fixed_version`, `nodsa`, `nodsa_reason`, `debianbug` and the
  status in the other suites. `patchradar.debian_status` turns them into seven
  positions, each with one next step: fixed here (rebuild, the image is stale),
  fixed in another suite (a fix exists — ask for a stable update), scheduled for a
  point release (waiting ends at a dated event), no-dsa postponed or ignored
  (later, or never — two opposite verdicts in a two-word vocabulary), open in
  every suite (nothing to ask for; evidence on the bug is what moves it),
  undetermined (nobody has checked — ours to settle), and untracked.

  Run against our own five Debian findings on 2026-09-29, it corrected two of
  them. `attr` and `acl` were recorded here as *no fix published*; they are in
  fact fixed in unstable (attr 1:2.6.0-1, acl 2.4.0-1) and filed no-dsa for
  trixie with Debian's own note that the fix arrives in a **point release** and
  cannot be backported piecemeal. So the wait has an end and a date, and the
  entries in `SECURITY-EXCEPTIONS.toml` now say so, with shorter review dates.
  `zlib` CVE-2026-85091 and `perl` CVE-2026-82560 are the other case: open in
  bookworm, trixie, sid and forky alike, nothing scheduled, Debian bugs 1146895
  and 1148455 — where a reachability note from us would be worth more than
  another rebuild.

  `--file` reads a saved snapshot, because the tracker is ~75 MB and asking the
  same question twice should not download it twice. The tests use fixtures and
  never touch the network.

- **`tools/inventory.ps1` — the collector that writes what `import` reads.** The
  command above documented its input as "the JSON an inventory collector writes",
  and that collector lived in one folder on one laptop, in no repository at all. A
  command whose input nobody else can produce is half a feature, and every number
  the entry above cites from it — 147 registry entries, 109 products, 5 answerable
  by version — was unreproducible by anyone.

  It is not packaged and not installed: a fixture recorder, run by hand from the
  checkout on the machine being surveyed, writing one JSON file and taking no
  decisions. The file boundary is why any of this can be tested — the analysis is
  Python, reading recorded snapshots on a machine that never saw the subject.

  Fourteen tests pin the seam, which nothing was watching: the two halves are in
  different languages and cannot import each other, so renaming `installedSoftware`
  in the script would leave every existing test green while `import` surveyed
  nothing. They also pin the two properties that make it safe to run on a machine
  under diagnosis — no `Win32_Product` enumeration, which would reconfigure every
  installed MSI, and no mutating verb anywhere.

### Changed

- **The CVE count means something different.** The three collectors were
  concatenated and de-duplicated nothing, so a CVE that NVD scored and CISA
  lists arrived twice — once with a score, once exploited with
  `severity: "UNKNOWN"`. They are now merged into one row, which keeps the real
  score and the exploitation fact together.

  So the number a scan reports changes from records returned to CVEs found. On a
  machine where the sources overlap it will be **smaller than it was**, not
  because anything improved but because it used to count some of them twice.
  Anything reading that number will see it move.

- The report has a `Priority` column, and the rows are no longer in the order
  the sources answered.

### Fixed

- **A scanner going quiet is no longer read as a record gone stale.** The new gate
  fails when an exception matches nothing, so that the file cannot drift away from
  the product — and on 2026-09-29 Docker Scout simply stopped reporting
  CVE-2026-82560 against exeradar, GitHub marked that alert `fixed` with nobody
  having dismissed it, and the published image had not changed. Deleting the entry
  would have been wrong: patchradar and mailradar hold the same CVE both open and
  closed, having already lost and regained it the day before. A rule that demands
  one commit to remove an entry and another to put it back is a rule people stop
  reading.

  What separates drift from a quiet run is whether GitHub has the finding at all.
  An entry matching an alert that is *closed* is reported and does not fail; one
  matching nothing in either state still fails. A closed Scout alert does not
  settle a Snyk entry for the same CVE, because those two disagree about these
  packages routinely.

- **A successful scan ended in a traceback.** With the report printed in full
  and an exit code of 0, a terminal run could finish with
  `ImportError: sys.meta_path is None, Python is likely shutting down` from
  Rich's `FileProxy`. While the spinner runs, Rich replaces the streams with a
  proxy that holds text until it meets a newline, and restores them without
  flushing it; a partial line written by a library is then printed when the
  interpreter finalises the proxy, too late to import anything. Nothing about
  the result was wrong, and nobody watching could tell.

  Only on a terminal, which is why it never surfaced in runs redirected to a
  file. The fix was already in CookieRadar and had not been carried anywhere
  else.

- Two rows for one CVE, ranked differently, one of them claiming
  `severity: UNKNOWN` for a flaw a scoring body had scored. See **Changed**.

### Documentation

- `RELEASING.md`, two CHANGELOG entries and the docstrings and comments of
  `cvss.py`, `collectors/msrc.py`, `cli.py` and their tests are in English, like
  the rest of the repository. The quoted text of Italian law in
  `tests/test_law_sources.py` stays in Italian: the tests assert on those words.

---

## [2026.41] — 2026-09-27
### Added

- **CISA KEV is a source, not a promise.** It had been listed as "Coming soon"
  in the README since the first release. It now runs in every scan, served from
  a process-wide snapshot like the Debian tracker — the catalogue is one
  document of 1,726 entries, so a scan costs one download rather than one per
  package.

  KEV answers a question the other sources do not: not how bad a flaw would be,
  but whether it is **being exploited right now**, with CISA's own remediation
  deadline attached. Measured on a real machine on 2026-09-26, across 695 CVEs
  matched against installed software: ordering by CVSS put five 10.0 entries on
  top, **none of them exploited**, while the four listed in KEV scored 9.8,
  8.8, 8.6 and 7.8 — below all five. Severity alone ranks the wrong things
  first.

  The collector deliberately supplies **no severity of its own**. Mapping
  "exploited" to CRITICAL would manufacture a score CISA never gave and make it
  indistinguishable from one a scoring body assigned; the fact travels as
  `known_exploited`, alongside `kev_due_date` and `kev_ransomware`.

  One trap is pinned by a test: CISA writes the strings `"Known"` and
  `"Unknown"`, and `bool("Unknown")` is `True`. Passing that field through
  unconverted would mark 1,610 of the 1,726 entries as ransomware-linked.

### Fixed

- **The CVSS scales, as FIRST publishes them — and there are two.**
  `patchradar.cvss` now holds the v3.x thresholds and the v2 ones in a single
  place, and they are not the same: v2 has no `Critical` and calls everything
  from 7.0 to 10.0 `High`, while v3 reserves `None` for 0.0 and starts `Low` at
  0.1.

  The hand-written table in `collectors/msrc.py` returned `LOW` for a score of
  0.0, where the specification says `NONE`. No test pinned it.

  The difference is not academic. Among 695 CVEs measured on a real machine on
  2026-09-26, `CVE-2014-0566 10.0 HIGH` (v2) and `CVE-2018-4872 10.0 CRITICAL`
  (v3) sit side by side: two 10.0s with different labels, both correct on their
  own scale. Hence a rule for anyone displaying this data — **never a label
  without its version beside it, and never an ordering by label**, because a 9.8
  CRITICAL would end up above a 10.0 HIGH.

  v2 and v3 do not convert into one another: they are different metrics and
  FIRST publishes no conversion table. A score whose version is not among those
  tabulated here yields `UNKNOWN`, v4.0 included, instead of borrowing the scale
  it most resembles.

- **`UNKNOWN` had no colour.** Three collectors already produce it, and with no
  entry in the palette those rows came out white, indistinguishable from any
  other. It is now magenta and deliberately not dimmed: a grey row reads as
  "negligible" while the true statement is "not measured", and the two resemble
  each other closely enough to be confused.

- **The README understated the product.** `Debian Security` had shipped,
  complete and tested, while the source table still advertised it as "Coming
  soon". A contract test now asserts that every collector defining `fetch_cves`
  is imported by the API, called in `_scan_one`, and named in the README — a
  collector that exists but is never invoked passes all of its own tests.

  The same test surfaced `collectors/snyk.py`: a zero-byte file present since
  the beginning. It is recorded as a known placeholder rather than deleted, and
  the suite now fails if it grows code without being wired in.

---

## [2026.40] — 2026-09-26
### Changed

- **Baseline: the five Radar restart from a common number.** They had drifted to
  .32, .12, .11, .6 and .3 of the same generation, which left the shared part of
  the version meaning nothing at all. The highest count in the suite was taken,
  rounded up for headroom, and every Radar starts again from 2026.40 — a jump
  for most of them, and a number that means the same thing in all five.

  From here the count belongs to each Radar again, and something urgent gets a
  third segment on top: 2026.40.1 before 2026.41, the way a suite has always
  done it. 2026 is a settling year; from 2027 the count moves when the code
  moves.

- **The Docker image builds from this repository instead of from a published
  release.** The Dockerfile could only install `patchradar==${PATCHRADAR_VERSION}`
  from PyPI, with a default of `2026.8.33` — an August release, while the package
  had moved on — so `docker build .` produced an image of old code and there was
  no way at all to build one from the working tree. `PATCHRADAR_SOURCE` now picks
  between `local` (the default, so a plain build tests what is in front of you)
  and `pypi`, which requires a version and fails without one. A new
  `docker-build-check` workflow builds the image and runs a smoke test inside it
  without publishing anything: it verifies that the container user can create the
  database where the volume actually is, which is the failure that once emptied
  the watchlist on every container recreation.

### Fixed

- **An NVD API key, paced requests, and a scan that admits a source was
  silent.** Without a key NVD allows five requests per rolling thirty seconds,
  and the scanner sent them as fast as it could: the throttling that followed
  came back as empty results, which the report presented as "no CVEs" — the
  strongest possible claim, produced by not having asked. A key is read from the
  environment when present, requests are paced to what the tier actually allows,
  and a source that did not answer is reported as a source that did not answer
  rather than as an absence of findings.

## [2026.9.6] — 2026-09-24

### Fixed

- **The Debian tracker snapshot is no longer a boolean that promises a value.**
  `_is_fresh()` returned `True` while guaranteeing that `_snapshot` is not
  `None` — a guarantee visible only to a reader who opened the function. It is
  now `_fresh_snapshot()`, which returns the value or `None`, so "fresh" and
  "present" cannot drift apart: a caller cannot act on one without holding the
  other.
- **A law that could not be verified now says what that costs.** The report
  warned that an act could not be fetched and, separately, printed
  `SHA256: not available` against each citation, with nothing joining the two —
  so a missing hash read as a defect in the hashing. It is not: with no
  verified text there is nothing to hash, and printing one anyway would assert
  a verification that never happened. The warning now states the consequence,
  and the three states are pinned by test: `verified` and `cache` both keep the
  hash, only `unavailable` loses it.
- **`PATCHRADAR_HOME` is no longer taken literally.** `~/cache` made a
  directory actually named `~`, which is what anyone writing that in a
  Dockerfile `ENV` got. A relative value resolved against the working
  directory, so the cache landed somewhere different depending on where the
  command ran from and quietly stopped being one cache. And `"   "` is truthy,
  so whitespace became a directory name. A tilde is expanded, a blank value
  means unset, and a relative value is read against `$HOME`.
- `get_cves` declared `software: str` and defaulted it to `None`.
- The release scripts read and rewrote `pyproject.toml` and `__init__.py` with
  the locale deciding the encoding both ways: on a host that is not UTF-8, a
  release would have rewritten every non-ASCII character in the file it was
  bumping.

### Changed

- ruff, mypy, hypothesis and mutmut are development dependencies. A `Quality`
  workflow runs ruff and mypy on every push and pull request; mutation testing
  runs on Saturdays and never blocks, because a surviving mutant is a finding
  rather than a failure.
- Twelve new properties over generated input. `date_windows` is checked across
  its whole range rather than at the eight parametrised values: no window can
  ever be wide enough for NVD to refuse it, no gap is left between chunks, and
  the number of requests is the fewest the arithmetic allows. `sanitize_cve` is
  checked against generated text because a CVE description is
  attacker-influenced.
- A contract test refuses any code that lets the locale choose a text encoding.
  The check uses the AST rather than a regular expression, so an argument
  written on its own line is still seen.
- The host-timezone case called `time.tzset()`, which exists only on POSIX: on
  Windows it failed with `AttributeError` and took the Sonar contract test down
  with it, since that one runs this file in a subprocess. The assertion is
  split out so it runs on every platform; only the POSIX mechanism is skipped,
  with a stated reason.
- **This CHANGELOG, and every string the tool writes itself, are now in
  English** — which the other four Radar already were. The report's section is
  `Provisions applied` rather than `Norme applicate`, and finding titles, scope
  notes and evidence lines follow. The 36 earlier entries were translated with
  it, so the file reads as one document rather than two. What the tool *quotes*
  is unchanged: a provision's text is fetched from the official Italian version
  of each act and hashed, so translating it would change every SHA-256 in every
  cache and report "the law changed" for every citation on the next run, for
  nothing.

---

## [2026.9.5] — 2026-09-19

### Added

- **Provisions applied.** `patchradar scan` ends with the provisions that
  concern the CVEs it found, each with the SHA-256 of the exact text applied
  and the date of that version. The text is downloaded from EUR-Lex on every
  scan and saved in `~/.patchradar/law_cache.json` (`PATCHRADAR_HOME` changes
  the directory); a text that has changed is reported with its previous hash.
  With no network the cached copy is cited, or else "SHA256: not available". A
  failure of the check never fails the scan.
  - GDPR art. 32(2): critical CVEs; art. 25: CVEs with no patch (analysed by
    NVD and with no reference tagged "Patch"); art. 32: CVEs with a high impact
    on confidentiality (CVSS `C:H`).
  - NIS2, directive (EU) 2022/2555, art. 21: critical and unpatched CVEs. The
    report notes that NIS2 binds only essential and important entities.
- **NVD and MSRC collectors**: new fields `patch_available` (patch present,
  absent or unknown) and `confidentiality_impact` (HIGH/LOW/NONE from CVSS).
  Neither is stored in the database.

---

## [2026.9.4] — 2026-09-19

### Added

- **A `--version` option.** `patchradar --version` prints
  `PatchRadar <version>` and exits without initialising the database. The
  version is read from `patchradar.__version__`, which
  `scripts/bump_version.py` keeps in step with `pyproject.toml`.

---

## [2026.9.3] — 2026-09-18

Closes the warnings from the audit: a failed scan no longer presents itself as
"no CVEs", the CSP actually blocks injected scripts, dates from different
sources sort chronologically, and SonarCloud measures coverage again.

### Security

- **CSP with `'unsafe-inline'` on `script-src`.** The page used inline handlers
  (`onclick=`, `onkeydown=`, `oninput=`, `onchange=`) and an inline `<script>`
  block, so the policy had to allow inline script and stopped nothing: an `on*=`
  attribute that escaped escaping would have run. The script moved to
  `/static/app.js` and every handler is attached with `addEventListener`, so
  `script-src` is now just `'self'`. `object-src 'none'` and `base-uri 'none'`
  were added too. Removing only the handlers would not have been enough: under
  `script-src 'self'` the inline `<script>` block is refused as well, and the
  page would have run nothing at all.
- **Control characters in API responses.** `sanitize_cve` claimed to remove
  "null bytes and control characters" but removed only `\x00`. ESC, BEL,
  backspace and the C1 controls — including `\x9b`, the 8-bit CSI — reached the
  response, and the same records are printed to a terminal by the CLI, where ESC
  opens an ANSI sequence. All C0 controls, DEL and C1 are now removed except tab
  and newline; `\r\n` and `\r` are normalised to `\n`.

### Fixed

- **A failure of the source looked like "no CVEs".** Every collector caught any
  exception and returned `[]`: a 403/429 from NVD (which limits keyless clients
  to five requests every 30 seconds), a 503 from Debian, a DNS error or a proxy
  answering in HTML all produced the same output as a clean scan —
  `nginx — no CVEs found`. For a vulnerability monitor that is the worst way to
  fail. Collectors now raise `CollectorError` with the source, a reason
  (`rate_limited`, `forbidden`, `server_error`, `http_error`, `network`,
  `bad_payload`) and the HTTP code; the CLI names the source that failed and
  declares the results incomplete, and the UI shows "Scan incomplete" instead of
  "Found 0 CVEs".
- **CVEs did not sort chronologically.** Each source stored its date in its own
  format: NVD `2026-08-15T00:00:00.000` with no zone, Debian with `+00:00` and
  microseconds, MSRC with no zone, with `Z`, or with an offset. The column is
  TEXT, so `ORDER BY published_at DESC` compared strings:
  `…T20:00:00-07:00` (03:00 UTC the next day) sorted after `…T23:00:00+00:00`,
  and with `LIMIT` the newest CVEs could fall off the page. Dates are now
  normalised on save to one fixed-width UTC form, `YYYY-MM-DDTHH:MM:SSZ`; times
  with no zone are read as UTC, which is how NVD and MSRC publish them, whatever
  the host's zone.
- **The UI froze on any API error.** `api()` reported the error and then
  returned `{}`, and almost every caller dereferenced it: `loadWatchlist` raised
  `TypeError` and stopped the page loading, `loadStats` wrote `undefined` into
  the cards, `addSoftware` replaced the real error with "already in watchlist",
  `removeSoftware` confirmed "Removed" when nothing had been, `openCveDetail`
  opened an empty modal on a 404. A non-JSON 200 escaped as an unhandled
  rejection, because `r.json()` was not awaited inside the `try`.
- **`patchradar status` crashed on a null severity.**
  `cve.get("severity", "UNKNOWN").upper()` uses the default only when the key is
  absent; the column is nullable, so a row with severity `NULL` raised
  `AttributeError`.
- **A CVSS score of 0.0 shown as "N/A".** In both the CLI and the UI the test
  was on the value's truthiness, and `0.0` is false: a real score of zero was
  indistinguishable from "no score". A score arriving as a string also raised
  `ValueError` in the CLI.

### Changed

- **A new collector contract:** an empty list means only that the source
  answered with no CVEs. Results already gathered before an error are kept in
  `CollectorError.partial` and saved; if MSRC fails on one month, the months
  already downloaded are not lost.
- A 200 response with an empty or non-JSON body is now a `bad_payload` error,
  not zero CVEs.
- A 404 from MSRC still means a month not yet published and is not an error.
- NVD's 403 is classified `forbidden` rather than `rate_limited`: NVD uses it
  for exceeding the keyless quota, but the same code can mean an invalid key.
- The response from `POST /api/scan` includes an `errors` field with the
  software, source, reason and HTTP code of every source that failed.
- At start-up, `init_db()` rewrites dates saved before this release into the
  canonical form; values that cannot be parsed become `NULL` and sort last. The
  operation is idempotent.
- The web page loads its script from `/static/app.js`, served from the same
  origin. `style-src` keeps `'unsafe-inline'`: the page uses `style=` attributes,
  and CSS cannot execute script.

### CI

- **SonarCloud was measuring no coverage at all.**
  `sonar.coverage.exclusions=**/*` excluded every file, and the workflow
  produced no report anyway: removing only the exclusion would have shown 0%.
  The workflow now runs the suite with `pytest --cov` and produces
  `coverage.xml` before the scan, Sonar reads it through
  `sonar.python.coverage.reportPaths`, and the exclusion is narrowed to
  `static/**` and `templates/**` (JS and HTML, exercised by the Node harness,
  which produces no coverage report). `relative_files = true` makes the report's
  paths relative to the checkout, so SonarCloud resolves them. The quality gate
  may go red on the first analysis, now that it sees real coverage.

### Added

- A Node harness (`tests/js/ui_harness.js`) that runs the page's real script
  against a minimal DOM with a stubbed `fetch`. It does not execute `on*=`
  attributes, just as a browser under the new CSP would not, so a control counts
  as working only if the script really attached it.
- Test suite grown from 370 to **912 tests**.

---

## [2026.9.2] — 2026-09-17

Closes the logic defects the code audit turned up: false positives and false
negatives in the collectors, missing validation on import, and database
isolation in the tests.

### Security

- **Watchlist import with no validation at all.**
  `POST /api/watchlist/import` applied only `strip().lower()[:100]`, while
  `POST /api/watchlist/{software}` enforced `^[\w\s\-\.]+$` and
  `max_length=100`. Everything the path route refused could be introduced
  through import: `evil<script>alert(1)</script>` and `evil[bold]x` both reached
  the database. Both routes now share `normalise_software_name()`, so they can
  no longer diverge.
- **Multi-line names accepted by the validator.** The pattern used `\s`, which
  includes newline and tab: `"a\nb"` was a valid name on both routes. Replaced
  with a literal space (`^[\w \-\.]+$`).
- **`DELETE /api/watchlist/<name>` deleted data nobody asked it to.** The
  cascading deletion of CVEs ran unconditionally, even when the software was not
  in the watchlist: the call returned `false` while emptying the CVE history for
  that name. The cascade now runs only if a row was really removed.

### Fixed

- **Container data lost on every restart.** `docker-compose.yml` mounted the
  volume on `/root/.patchradar`, but the image runs as the unprivileged
  `patchradar` user and the application writes to `/home/patchradar/.patchradar`.
  The volume stayed empty and the watchlist and CVE history vanished whenever
  the container was recreated — silently, because the database was created in
  the internal filesystem regardless. Verified end to end on the published
  image.
- **7,924 phantom CVEs from the Debian Security Tracker.** When a package had no
  entry for the target release, `releases.get(release, {})` returned an empty
  dict, `status` came out `""` — which is not `"resolved"` — and the CVE was
  reported as **open**. Measured against the real feed: 7,924 CVEs with no
  `trixie` entry across the whole tracker. Per package: **postgresql 109 → 0**
  (100% noise), **python 332 → 173** (47%), **linux 2,226 → 1,631** (26%).
  Status also moves from a blacklist to the whitelist `{open, undetermined}`.
- **A whole Patch Tuesday missing.** MSRC months were derived in steps of 30
  days, which cannot enumerate calendar months: from 2026-03-31 with
  `days_back=90` the sequence was `Dec, Jan, Mar` — **February skipped
  entirely**, so a complete Patch Tuesday was never downloaded. Replaced with a
  walk over calendar months, contiguous by construction.
- **Debian severity always UNKNOWN for the urgencies that matter.** The mapping
  table was built on Debian BTS *bug severities* (`grave`, `serious`,
  `important`, `moderate`, `critical`), which the Security Tracker never emits.
  The real values — verified against the feed: `not yet assigned`,
  `unimportant`, `low`, `medium`, `high`, `end-of-life` — fell through to
  UNKNOWN, making `high` and `medium` invisible to the CRITICAL/HIGH filters and
  to the severity chart.
- **One malformed field aborted the entire scan.** Collectors wrapped only the
  HTTP call in `try/except`; all the parsing after it indexed the JSON directly.
  `d["lang"]` raised `KeyError` on an NVD description missing that key;
  `item.get("cve", {})` returned `None` when the key was present but null,
  because the default does not apply; `vuln.get("RevisionHistory", [{}])[0]`
  raised `IndexError` on a list that was present but empty.
- **One malformed MSRC entry discarded the whole month.** The `try/except` sat
  *outside* the loop over vulnerabilities, so a single exception silently lost
  every later CVE in that monthly document. Moved to per-record.
- **HTTP 500 on non-string elements in an import.** `sw.strip()` assumed a
  string: `{"software": [123]}` produced `AttributeError` and a 500 rather than
  a validation error.
- **Locale-dependent month names.** `strftime('%b')` follows `LC_TIME`: on an
  Italian machine it produced `set` instead of `Sep`, every MSRC request
  answered non-200, and the collector returned zero CVEs without reporting
  anything. Replaced with the `MONTH_ABBR` constant.
- **The test suite wrote to the user's real database.** Tests ran against
  `~/.patchradar/patchradar.db`, leaving fixtures in it (`testapp`,
  `duplicate-test`, a 101-character name) and deleting rows from it. A session
  fixture now redirects `DB_PATH` to a temporary directory. Verified: the real
  database is byte-identical (sha256 and mtime) after a full suite.

### Changed

- Over-long names are **refused** rather than silently truncated to 100
  characters: monitoring a name other than the one asked for is worse than
  refusing it.
- CVEs with no `id` are discarded rather than saved with `id=""`: the id is the
  primary key, and several records without one collided with each other.
- `days_back` now really determines which MSRC months are queried. The old fixed
  margin of 30 days cost roughly 276 needless HTTP requests a year with
  `days_back=7`.
- The response from `/api/watchlist/import` exposes a third set, `rejected`,
  alongside `added` and `skipped`; the UI reports it.
- Both watchlist routes normalise the name the same way, so they write the same
  canonical value to the database.
- `database.py` exposes `DEFAULT_DB_PATH` alongside `DB_PATH`, so the production
  location stays known when the active value is redirected.
- The `DELETE` route stays deliberately permissive (no pattern,
  `max_length=200`): tightening it would make it impossible to delete the names
  that reached the database before this release.

### Added

- `logger.debug`/`logger.warning` on discarded records and on payloads of an
  unexpected shape, in place of silent failure.
- Test suite grown from 105 to **370 tests**, with dedicated files for escaping,
  scan hardening, the Docker contract, Debian release scope, MSRC month
  enumeration, parser robustness, watchlist removal, import validation and
  database isolation.

---

## [2026.9.1] — 2026-09-17

The first round of fixes from the audit: markup injection in the CLI, a missing
health endpoint, hardening of `/api/scan`, and turning the tests on in CI.

### Security

- **Markup injection in the CLI's output.** Every value of external origin
  reached an f-string interpreted by Rich: CVE descriptions, software names and
  scan targets. A hostile description could apply colours, hide a CRITICAL CVE,
  or place a clickable OSC-8 hyperlink inside a security tool. Fixed with
  `escape()` on the f-strings and `Text()` on table cells, which Rich always
  renders verbatim.
- **`/api/scan` with no authentication and no limits.** The endpoint had no
  authentication dependency at all, while the Docker image binds to `0.0.0.0`.
  An optional API key was introduced via `PATCHRADAR_API_KEY`, compared with
  `hmac.compare_digest`, and applied to `/api/scan` and the watchlist write
  routes. When the variable is unset the endpoints stay open, for compatibility
  with local use, and a warning is emitted at start-up.
- **No deadline on a scan.** A slow feed could hold a worker indefinitely
  (MSRC 4×30s + NVD 30s + Debian 60s per package, over an unbounded watchlist).
  Added `asyncio.timeout()` with a budget configurable through
  `PATCHRADAR_SCAN_TIMEOUT` (default 600s) and an explicit `timed_out` flag in
  the response, so a truncated scan does not look complete.

### Fixed

- **Crashes on entirely legitimate CVE descriptions.** Unix paths in square
  brackets (`[/tmp]`, `[/etc/passwd]`) raised `MarkupError` and aborted
  `patchradar scan`; references such as `[i]` were silently stripped from the
  text, corrupting the description of the vulnerability.
- **375 MB downloaded per scan instead of 75 MB.** The Debian Security Tracker
  dump (measured: 75,173,966 bytes) was re-downloaded **once per monitored
  package**: with five items in the watchlist, five identical downloads. A cache
  with a one-hour TTL and an `asyncio.Lock` reduces the cost to a single
  download per scan and stops concurrent scans each starting their own. A failed
  download is never cached.
- **The Docker healthcheck always failed.** The Dockerfile and docker-compose
  probed `http://localhost:8000/health`, which did not exist: the container was
  permanently `unhealthy`, causing restart loops under
  `restart: unless-stopped` and blocking any `depends_on: service_healthy`.
- **CI never ran the tests.** The `Tests` workflow ran only
  `patchradar --help` and `patchradar list`; `pytest` was never invoked. On top
  of that `respx`, imported by the suite, was declared in no dependency group,
  so the tests were not even installable from `pyproject.toml`.
- **Five tests failed on a clean machine.** `ASGITransport` does not run the
  `lifespan` handler, so `init_db()` was never called during the API tests: they
  passed only when an earlier test had already created the database.
- **Crash on `description=None`.** The truncation expression called `len()` on a
  value the Debian collector can return as null. Replaced by the `_truncate()`
  helper.

### Added

- A `GET /health` endpoint that checks the database is reachable and answers 503
  when it is not writable. Deliberately unauthenticated: a healthcheck should
  not have to carry a credential.
- Environment variables `PATCHRADAR_API_KEY` and `PATCHRADAR_SCAN_TIMEOUT`.
- A `Run test suite` step in the CI workflow, across all five Python versions in
  the matrix; `respx` added to the `dev` dependency group.
- `tests/conftest.py` with session-level database initialisation and a reset of
  the Debian cache between tests.

### Changed

- The UI keeps the API key in `localStorage` and asks for it on the first 401.
- The UI reports a truncated scan explicitly rather than showing it as complete.

---

## [2026.8.34] — 2026-08-26

### Fixed

- Documented the `HTTPException` responses on the API endpoints (SonarQube
  S8415).
- `CHANGELOG_FILE` defined as a constant instead of repeating the literal, and a
  self-assignment corrected (S1656).
- `days_back` bounded to a safe range in the MSRC collector.
- UI accessibility: `aria-label` on the add field, file import and search;
  `role="dialog"` and `aria-modal` on the modal overlay (S6848);
  `Number.parseInt` in place of the global `parseInt` (S7773).

### Changed

- Extracted `_scan_target` in the CLI and dedicated helpers in `msrc.py` to
  reduce cognitive complexity (S3776).

### Added

- A CI-based SonarCloud analysis workflow, with `pytest-cov` for the coverage
  report.

---

## [2026.8.33] — 2026-08-25

### Security

- The Docker container runs as a non-root user.
- `setuptools` and `msgpack` pinned to exact versions; `msgpack` moved to 1.2.1
  to fix a HIGH CVE; `--only-binary :all:` on the pip installs.
- Every GitHub Action in the workflows pinned to a full commit SHA.

### Fixed

- The PatchRadar version pinned and passed through `ARG` from CI to the Docker
  build.
- A 60-second wait for PyPI propagation before the Docker build.
- Fixed publishing to PyPI (`release/v1` pinned to a SHA, `pip install` flags
  corrected, wheel metadata verification disabled).

### Added

- `sonar-project.properties` for an accurate Python analysis.

---

## [2026.8.32] — 2026-08-22

### Changed

- Removed the global `asyncio` marker from the tests, applying it only to the
  asynchronous ones.

---

## [2026.8.31] — 2026-08-21

### Added

- Tests for the Debian Security Tracker collector.

---

## [2026.8.30] — 2026-08-20

### Added

- Debian Security Tracker collector.

---

## [2026.8.29] — 2026-08-20

### Fixed

- Error handling in the UI's `api()` function.

---

## [2026.8.28] — 2026-08-20

### Security

- Added a Trivy security scanner workflow.
- Added Dependabot configuration and a security policy.

### Fixed

- `pkg_version` used for the application version, duplicate imports removed.
- `save_cve` assigns the cursor, so `rowcount` is returned correctly.

### Added

- Python 3.14 in the CI matrix, and 3.15-dev as experimental.
- Renovate configuration.

### Changed

- Minimum dependency versions raised to the latest stable.
- Five GitHub Actions updated to the next major (Dependabot #14-#18).

---

## [2026.8.27] — 2026-08-19

### Fixed

- Assorted UI corrections.

### Added

- A PowerShell script for winget integration.

---

## [2026.8.26] — 2026-08-19

### Added

- Bulk import of software into the watchlist from a file.

---

## [2026.8.25] — 2026-08-19

### Added

- A search filter on the CVE table.

---

## [2026.8.24] — 2026-08-19

### Security

- CVE scanning with Docker Scout in the Docker workflow.
- Explicit permissions in the workflows, for compatibility with CodeQL.

---

## [2026.8.23] — 2026-08-19

### Security

- Base image moved to Debian trixie, and PyPI dependencies pinned to safe
  versions.

---

## [2026.8.22] — 2026-08-19

### Security

- `apt-get upgrade` in the Dockerfile, to fix a HIGH OpenSSL vulnerability.

---

## [2026.8.21] — 2026-08-19

### Fixed

- Orphaned CVEs are deleted when the software is removed from the watchlist.

### Added

- CodSpeed performance benchmarks.

---

## [2026.8.20] — 2026-08-16

### Changed

- CHANGELOG rewritten with the full history from 2026.8.4 to 2026.8.19.

---

## [2026.8.19] — 2026-08-16

### Added

- A CVE detail modal in the UI.

### Fixed

- Watchlist overflow in the UI.

---

## [2026.8.18] — 2026-08-16

### Changed

- README updated: MSRC live, inline changelog removed.

---

## [2026.8.17] — 2026-08-16

### Added

- MSRC collector for Microsoft's Patch Tuesday.

---

## [2026.8.16] — 2026-08-16

### Changed

- GitHub Actions updated to versions compatible with Node.js 24.

---

## [2026.8.15] — 2026-08-16

### Fixed

- Replaced the deprecated `@app.on_event` with the `lifespan` handler.

---

## [2026.8.14] — 2026-08-16

### Added

- A complete test suite: CLI, mocked NVD collector, database CRUD.

---

## [2026.8.13] — 2026-08-16

### Added

- Docker support: Dockerfile, docker-compose and `.dockerignore`.
- A build-and-push workflow for Docker Hub.
- `RELEASING.md` with a checklist and the release process.

---

## [2026.8.12] — 2026-08-16

### Security

- Fixed a DOM XSS (CWE-79) in the UI's severity chart.

### Added

- git-cliff integration for automatic changelog generation.

---

## [2026.8.11] — 2026-08-16

A version-only release; no code changes.

---

## [2026.8.10] — 2026-08-16

### Security

- Middleware with a Content-Security-Policy and security headers.
- Input validation on every endpoint.
- Output sanitisation for CVE data.

### Added

- A real test suite in place of the placeholder.
- `bump_version.py` and `release.py` scripts.

---

## [2026.8.7] — 2026-08-15

### Security

- Fixed a DOM XSS (CWE-79) in the UI: `innerHTML` replaced with
  `createElement`/`textContent`.

### Fixed

- `api/main.py` rewritten, dynamic version in the UI.

---

## [2026.8.6] — 2026-08-14

### Fixed

- Dynamic version in the UI, and the version badge updated.

---

## [2026.8.5] — 2026-08-14

### Fixed

- UTF-8 encoding for the HTML template on Windows.

---

## [2026.8.4] — 2026-08-14

### Changed

- README badges updated.

---

## [2026.8.3] — 2026-08-14

A version-only release; no code changes.

---

## [2026.8.2] — 2026-08-14

First public release.

### Added

- The first working release: CLI, NVD collector, SQLite database.
- A web UI with a dashboard, watchlist, CVE table and charts.
- GitHub Actions for publishing to PyPI and for the tests.

---

### A note on the version numbers

Versions `2026.8.1`, `2026.8.8` and `2026.8.9` were never released: the number
in `pyproject.toml` was incremented but no tag was ever created. The jump from
`2026.8.34` to `2026.9.1` follows CalVer, which resets the patch when the month
changes.

[2026.9.6]: https://github.com/maksimtech/patchradar/compare/2026.9.5...2026.9.6
[2026.9.5]: https://github.com/maksimtech/patchradar/compare/2026.9.4...2026.9.5
[2026.9.4]: https://github.com/maksimtech/patchradar/compare/2026.9.3...2026.9.4
[2026.9.3]: https://github.com/maksimtech/patchradar/compare/2026.9.2...2026.9.3
[2026.9.2]: https://github.com/maksimtech/patchradar/compare/2026.9.1...2026.9.2
[2026.9.1]: https://github.com/maksimtech/patchradar/compare/2026.8.34...2026.9.1
[2026.8.34]: https://github.com/maksimtech/patchradar/compare/2026.8.33...2026.8.34
[2026.8.33]: https://github.com/maksimtech/patchradar/compare/2026.8.32...2026.8.33
[2026.8.32]: https://github.com/maksimtech/patchradar/compare/2026.8.31...2026.8.32
[2026.8.31]: https://github.com/maksimtech/patchradar/compare/2026.8.30...2026.8.31
[2026.8.30]: https://github.com/maksimtech/patchradar/compare/2026.8.29...2026.8.30
[2026.8.29]: https://github.com/maksimtech/patchradar/compare/2026.8.28...2026.8.29
[2026.8.28]: https://github.com/maksimtech/patchradar/compare/2026.8.27...2026.8.28
[2026.8.27]: https://github.com/maksimtech/patchradar/compare/2026.8.26...2026.8.27
[2026.8.26]: https://github.com/maksimtech/patchradar/compare/2026.8.25...2026.8.26
[2026.8.25]: https://github.com/maksimtech/patchradar/compare/2026.8.24...2026.8.25
[2026.8.24]: https://github.com/maksimtech/patchradar/compare/2026.8.23...2026.8.24
[2026.8.23]: https://github.com/maksimtech/patchradar/compare/2026.8.22...2026.8.23
[2026.8.22]: https://github.com/maksimtech/patchradar/compare/2026.8.21...2026.8.22
[2026.8.21]: https://github.com/maksimtech/patchradar/compare/2026.8.20...2026.8.21
[2026.8.20]: https://github.com/maksimtech/patchradar/compare/2026.8.19...2026.8.20
[2026.8.19]: https://github.com/maksimtech/patchradar/compare/2026.8.18...2026.8.19
[2026.8.18]: https://github.com/maksimtech/patchradar/compare/2026.8.17...2026.8.18
[2026.8.17]: https://github.com/maksimtech/patchradar/compare/2026.8.16...2026.8.17
[2026.8.16]: https://github.com/maksimtech/patchradar/compare/2026.8.15...2026.8.16
[2026.8.15]: https://github.com/maksimtech/patchradar/compare/2026.8.14...2026.8.15
[2026.8.14]: https://github.com/maksimtech/patchradar/compare/2026.8.13...2026.8.14
[2026.8.13]: https://github.com/maksimtech/patchradar/compare/2026.8.12...2026.8.13
[2026.8.12]: https://github.com/maksimtech/patchradar/compare/2026.8.11...2026.8.12
[2026.8.11]: https://github.com/maksimtech/patchradar/compare/2026.8.10...2026.8.11
[2026.8.10]: https://github.com/maksimtech/patchradar/compare/2026.8.7...2026.8.10
[2026.8.7]: https://github.com/maksimtech/patchradar/compare/2026.8.6...2026.8.7
[2026.8.6]: https://github.com/maksimtech/patchradar/compare/2026.8.5...2026.8.6
[2026.8.5]: https://github.com/maksimtech/patchradar/compare/2026.8.4...2026.8.5
[2026.8.4]: https://github.com/maksimtech/patchradar/compare/2026.8.3...2026.8.4
[2026.8.3]: https://github.com/maksimtech/patchradar/compare/2026.8.2...2026.8.3
[2026.8.2]: https://github.com/maksimtech/patchradar/releases/tag/2026.8.2
