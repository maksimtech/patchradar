"""Which versions a CVE affects, and where NVD says it was fixed.

The data is already in the payload the NVD collector downloads, in the
`cpeMatch` nodes of `configurations`, and until now nothing read it: a scan could
say a CVE mentions Notepad++ and not whether 8.9.8 is one of the versions it
affects. The shapes below were all observed on real payloads (Notepad++ 21 CVEs,
QNAP QTS 5.1.0 23 CVEs):

    versionEndExcluding: 8.9.6.4                       fixed in 8.9.6.4
    versionEndIncluding: 8.5.6                         last affected 8.5.6
    versionStartIncluding 8.9.4 + EndExcluding 8.9.6   8.9.4 <= v < 8.9.6
    criteria ...:notepad\\+\\+:8.9.3:*:*                that version only
    vulnerable: false                                  not an affected entry

**The distinction the honesty of the answer rests on.** `versionEndExcluding: X`
*is* the fixed version: NVD states the flaw is absent from X on. It is the only
form from which "fixed in" may be asserted. `versionEndIncluding: X` says only
that X is the last affected one — the release that fixed it exists and NVD does
not name it, so deducing "fixed in 8.5.7" from `versionEndIncluding: 8.5.6`
would publish a version number no source ever stated. There `fixed_version`
stays None and the note says what is actually known.

**A zero is not an absolution.** Notepad++ 8.9.8 has no CVE in NVD and five
vulnerabilities its author declared in the 8.9.8.1 release notes — a UAC
operation performed without verifying the caller among them — none of which was
ever assigned an identifier. `Summary.caveat` carries that sentence so a caller
cannot print "no known vulnerabilities" without it.

**Wired into both scans**, the CLI's and the API's, for a watchlist entry that
has both an installed version and a CPE (docs/DESIGN.md §5): `judge` gives each
CVE found by name one of three verdicts — affected, not affected, not evaluable
— `mark` applies it to a scan's records, and `closed_by` says what one update
closes. The verdict is stored with the version it was given for (§5.5).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

from patchradar.collectors.nvd import CVSS_METRIC_KEYS, scoring_entry
from patchradar.cpe import WILDCARDS, Cpe, split_fields
from patchradar.cvss import severity_for

# A dotted numeric version, optionally ending in lower-case letters the way
# OpenSSL numbered its releases before 3.0: 1.1.1t, then 1.1.1u, and after
# 1.0.2z came 1.0.2za. NVD records those fixes as they are written
# (`versionEndExcluding: 1.1.1u`), and refusing them answered "not affected" for
# every lettered 1.0.2 and 1.1.1 release. The letters are ordered as text, which is
# the order OpenSSL released them in. No other suffix: none of the sources read
# here put `-rc1` in a fixed version, and accepting one would mean inventing an
# order between rc1 and rc2 that no source confirms.
#
# Only OpenSSL's letters, then: one letter, or `z` and more letters (1.0.2za …
# 1.0.2zh, 1.1.1zz). Any run of letters used to pass, so `2.0beta`, `2.0rc` and
# `2.0alpha` were versions ordered *after* 2.0, and the fix in 2.0 made each of
# them "not affected" (#137); now they are not versions, as `8.9b1` was not. A
# single letter stays ambiguous — `2.0b` may be a beta — and is read as OpenSSL's.
_NUMERIC = re.compile(r"^(\d+(?:\.\d+)*)((?:[a-y]|z[a-z]*)?)$")

# The CPE wildcards. `*` is ANY and `-` is NA; neither is a low version number,
# and treating them as one is how a range comes to match everything.
_NOT_A_VERSION = {"*", "-", ""}

# Two versions whose component counts differ by more than this, and whose first
# components differ too, are treated as belonging to different schemes and are
# not ordered. `2.07` (a ThinkPad BIOS) against `16.0.14334.20918` (an Office
# build) is not a comparison with a wrong answer, it is a comparison with no
# meaning; `8.9.6` against `8.9.6.4` happens inside one scheme and must work.
# So must `8.9` against `8.9.6.4`: a shared major version is one scheme however
# many components either side writes, and refusing it answered "not affected"
# for a version older than the fix.
# A bare number is the exception: "160" against "161.0.1" is a major version
# against a release of the same product, as Mozilla's CNA writes the start of a
# branch. It counts as one scheme only when it is as wide as the other side's
# first component, so a year (2010) against an Office build (16.0...) or a small
# major (5) against a year-based version (2024.1.2) stays another scheme.
_SCHEME_TOLERANCE = 1


# One (number, letters) pair per component. Only the last can carry letters,
# and "" sorts before "a", so 1.1.1 < 1.1.1a < 1.1.1z < 1.1.1za < 1.1.2.
_Version = tuple[tuple[int, str], ...]


def _parts(text: object) -> _Version | None:
    """The version as (number, letters) pairs, or None when the text is not a version.

    Private on purpose. The tolerant reader for what Windows writes into the
    registry — '5, 1, 2, 3000', '2010' with a service pack, '1.7.0' with its
    update in a separate field — lives on the `feature/version-gap` branch as
    `versions.py`, and when that lands this should defer to it rather than grow
    a second dialect.
    """
    if not isinstance(text, str):
        return None
    cleaned = text.strip()
    found = _NUMERIC.match(cleaned)
    if cleaned in _NOT_A_VERSION or not found:
        return None
    numbers = [int(chunk) for chunk in found.group(1).split(".")]
    letters = [""] * (len(numbers) - 1) + [found.group(2)]
    return tuple(zip(numbers, letters, strict=True))


def orderable(version: str) -> bool:
    """Whether `version` is one the ranges can be compared with at all."""
    return _parts(version) is not None


def _bare_major(left: _Version, right: _Version) -> bool:
    """One side is a bare number ("160") as wide as the other's first component ("161.0.1")."""
    if len(left) != 1 and len(right) != 1:
        return False
    return len(str(left[0][0])) == len(str(right[0][0]))


def _comparable(left: _Version, right: _Version) -> tuple[_Version, _Version] | None:
    if (abs(len(left) - len(right)) > _SCHEME_TOLERANCE and left[0][0] != right[0][0]
            and not _bare_major(left, right)):
        return None
    width = max(len(left), len(right))
    zero = ((0, ""),)
    return left + zero * (width - len(left)), right + zero * (width - len(right))


@dataclass(frozen=True)
class Range:
    """A span of affected versions, in the terms NVD expressed it.

    `end_inclusive` is what separates "fixed in X" from "X is the last one
    known to be affected", so it is kept rather than normalised away.
    """

    exact: str | None = None
    start: str | None = None
    start_inclusive: bool = True
    end: str | None = None
    end_inclusive: bool = False
    # No exact, no start, no end: NVD naming the product with a `*` version,
    # which means every version of it.
    unbounded: bool = False
    # What else NVD's statement needs, besides the version, that the watchlist
    # cannot confirm: an update or edition the watched CPE does not name ("for
    # update beta"), or another product an AND configuration requires ("on
    # Android"). A range with conditions never makes a version "affected".
    conditions: tuple[str, ...] = ()

    def contains(self, version: str) -> bool:
        have = _parts(version)
        if have is None:
            return False
        if self.exact is not None:
            other = _parts(self.exact)
            if other is None:
                return False
            pair = _comparable(have, other)
            return pair is not None and pair[0] == pair[1]
        if self.unbounded:
            return True

        for bound, inclusive, below in ((self.start, self.start_inclusive, True),
                                        (self.end, self.end_inclusive, False)):
            if bound is None:
                continue
            limit = _parts(bound)
            if limit is None:
                return False
            pair = _comparable(have, limit)
            if pair is None:
                # Different version schemes: not a match, and not an error.
                return False
            mine, theirs = pair
            if below:
                if mine < theirs or (not inclusive and mine == theirs):
                    return False
            elif mine > theirs or (not inclusive and mine == theirs):
                return False
        return True

    def comparable(self, version: str) -> bool:
        """Whether `contains` can give a real answer about `version`.

        `contains` says False both for a version outside the range and for one
        it cannot order against the range — another scheme, or no version at
        all — and only the first is "not affected". This is what tells them
        apart.
        """
        have = _parts(version)
        if have is None:
            return False
        if self.unbounded:
            return True
        bounds = [self.exact] if self.exact is not None else [self.start, self.end]
        for bound in bounds:
            if bound is None:
                continue
            limit = _parts(bound)
            if limit is None or _comparable(have, limit) is None:
                return False
        return True

    def describe(self) -> str:
        if self.exact is not None:
            return f"only {self.exact}"
        if self.unbounded:
            return "every version"
        bounds = []
        if self.start is not None:
            bounds.append(f"{'>=' if self.start_inclusive else '>'} {self.start}")
        if self.end is not None:
            bounds.append(f"{'<=' if self.end_inclusive else '<'} {self.end}")
        return " and ".join(bounds)

    @property
    def fixed_version(self) -> str | None:
        """The version that fixes it, only where NVD states one.

        `versionEndExcluding` yes; `versionEndIncluding` no, because it names the
        last affected release and not the first sound one.
        """
        return self.end if (self.end is not None and not self.end_inclusive) else None


@dataclass(frozen=True)
class Hit:
    """One CVE that affects the version asked about."""

    cve: str
    score: float | None
    cvss_version: str | None
    severity: str
    published: str
    fixed_version: str | None
    affected_range: str
    note: str
    description: str = ""


@dataclass(frozen=True)
class Summary:
    """The answer in the form a report prints it."""

    version: str
    total: int
    worst: float | None
    target: str | None
    closed_by_target: int
    unresolved: int
    caveat: str
    hits: tuple[Hit, ...] = ()


# Said whether or not anything was found: a count of zero from NVD means no one
# requested an identifier, which is not the same as nothing being wrong.
CAVEAT = (
    "counted in NVD only. A CVE exists when someone asked for an identifier: "
    "Notepad++ 8.9.8 has none in NVD and five vulnerabilities its author "
    "declared in the 8.9.8.1 release notes."
)


def _score_of(cve: dict) -> tuple[float | None, str | None, str]:
    """(score, cvss version, severity), reading the metrics in the same order
    the NVD collector does — two parts of one tool must not disagree about which
    metric counts."""
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None, None, "UNKNOWN"
    for key in CVSS_METRIC_KEYS:
        entry = scoring_entry(metrics.get(key))
        if entry is None:
            continue
        # Bound before the check, so the narrowing applies to what is read below.
        raw = entry.get("cvssData")
        data = raw if isinstance(raw, dict) else {}
        score = data.get("baseScore")
        version = data.get("version")
        severity = entry.get("baseSeverity") or data.get("baseSeverity")
        # Derived rather than guessed: `cvss.severity_for` is the one place that
        # knows the v2 and v3 scales are different and that v4 has its own.
        return score, version, (severity or severity_for(score, version))
    return None, None, "UNKNOWN"


# The CPE 2.3 fields after the version, by their index in the formatted string,
# and how a reason names a value of each.
_FIELDS = {
    6: lambda v: "for the release with no update" if v == "-" else f"for update {v}",
    7: lambda v: f"for edition {v}",
    8: lambda v: f"for language {v}",
    9: lambda v: "for the standard edition" if v == "-" else f"for the {v} edition",
    10: lambda v: f"for target software {v}",
    11: lambda v: f"for target hardware {v}",
    12: lambda v: f"for {v}",
}

# How the operating systems NVD's AND configurations require are called in a
# reason; any other product is named by its CPE product field.
_PLATFORM_NAMES = {
    "android": "Android", "macos": "macOS", "mac_os_x": "macOS", "mac_os": "macOS",
    "windows": "Windows", "linux_kernel": "Linux", "iphone_os": "iOS", "ipados": "iPadOS",
    "chrome_os": "ChromeOS", "chromeos": "ChromeOS",
}


def _same(fields: list[str], vendor: str, product: str | None) -> bool:
    return (len(fields) >= 6 and fields[3].lower() == vendor
            and (product is None or fields[4].lower() == product))


def _platform(entries: list[dict]) -> str:
    """The products a node lists, as a reason names them: "on Android"."""
    names, systems = [], True
    for entry in entries:
        fields = split_fields(str(entry.get("criteria", "")))
        if len(fields) < 5:
            continue
        product = fields[4].lower()
        name = _PLATFORM_NAMES.get(product, product.replace("\\", "").replace("_", " "))
        systems = systems and fields[2] == "o"
        if name not in names:
            names.append(name)
    listed = " or ".join(names) or "another product"
    return f"on {listed}" if systems else f"with {listed}"


def _field_conditions(fields: list[str], seen: dict[int, set[str]],
                      watched: Cpe | None) -> list[str] | None:
    """What the fields after the version require, or None when the watched CPE
    names a different value: then the statement is about another update or
    edition, and does not apply.

    A specific value (`beta`, `esr`) is always a condition. `-` ("none": the
    release with no update, the standard edition) is one only when the record
    also names the product with another value in that field — Firefox's `-`
    beside `esr`; VS Code's lone `target_sw: -` chooses between nothing.
    """
    conditions = []
    for index, say in _FIELDS.items():
        value = fields[index].lower() if len(fields) > index else "*"
        if value == "*":
            continue
        mine = watched.field(index) if watched is not None else "*"
        if mine != "*":
            if mine != value:
                return None
            continue
        if value == "-" and not (seen.get(index, set()) - WILDCARDS):
            continue
        conditions.append(say(value))
    return conditions


def _ranges(cve: dict, vendor: str, cpe_product: str | None,
            watched: Cpe | None) -> tuple[list[Range], int]:
    """The ranges for that vendor and product, and how many entries were left
    out because the watched CPE names another update or edition."""
    vendor = vendor.lower()
    product = cpe_product.lower() if cpe_product is not None else None
    configurations = [c for c in cve.get("configurations") or [] if isinstance(c, dict)]

    # Which values each field takes across the product's vulnerable entries,
    # which is what makes a `-` a choice between editions or not.
    seen: dict[int, set[str]] = {}
    for configuration in configurations:
        for node in configuration.get("nodes") or []:
            for entry in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                if isinstance(entry, dict) and entry.get("vulnerable", False):
                    fields = split_fields(str(entry.get("criteria", "")))
                    if _same(fields, vendor, product):
                        for index in _FIELDS:
                            seen.setdefault(index, set()).add(fields[index].lower() if len(fields) > index else "*")

    found: list[Range] = []
    excluded = 0
    for configuration in configurations:
        nodes = [n for n in configuration.get("nodes") or [] if isinstance(n, dict)]
        joined = str(configuration.get("operator", "")).upper() == "AND"
        for node in nodes:
            entries = [e for e in node.get("cpeMatch") or [] if isinstance(e, dict)]
            node_joined = str(node.get("operator", "")).upper() == "AND"
            for entry in entries:
                if not entry.get("vulnerable", False):
                    # `vulnerable: false` describes the context in which another
                    # component is vulnerable. On CVE-2017-8803 the Notepad++
                    # node is exactly that, and counting it reports a CVE that
                    # does not concern the program.
                    continue
                fields = split_fields(str(entry.get("criteria", "")))
                if not _same(fields, vendor, product):
                    continue
                conditions = _field_conditions(fields, seen, watched)
                if conditions is None:
                    excluded += 1
                    continue
                # An AND of this node with others: Chrome *and* Android. The
                # statement is about the product on, or with, what they list.
                if joined:
                    conditions += [_platform([e for e in other.get("cpeMatch") or [] if isinstance(e, dict)])
                                   for other in nodes if other is not node]
                if node_joined:
                    conditions += [_platform([other]) for other in entries if other is not entry]

                start = entry.get("versionStartIncluding") or entry.get("versionStartExcluding")
                end = entry.get("versionEndIncluding") or entry.get("versionEndExcluding")
                if start is None and end is None:
                    version = fields[5]
                    found.append(Range(exact=version, conditions=tuple(conditions))
                                 if version not in _NOT_A_VERSION
                                 else Range(unbounded=True, conditions=tuple(conditions)))
                    continue
                found.append(Range(
                    start=start,
                    start_inclusive="versionStartIncluding" in entry,
                    end=end,
                    end_inclusive="versionEndIncluding" in entry,
                    conditions=tuple(conditions),
                ))
    return found, excluded


def ranges_in(cve: dict, *, vendor: str, cpe_product: str | None = None,
              watched: Cpe | None = None) -> list[Range]:
    """The affected ranges this CVE declares for that vendor, and product.

    `cpe_product` is the product field of the CPE in its escaped form — the
    `notepad\\+\\+` that the API wants, not the `Notepad++` a person reads.
    Passing the readable name raises nothing and matches nothing, which reads as
    "no vulnerabilities". Vendor and product are compared without regard to
    case, as CPE 2.3 names are matched.

    `watched` is the watchlist entry's CPE: an entry whose update or edition it
    contradicts is left out, and one whose update or edition it does not name
    carries that as a condition (`Range.conditions`), as does one in an AND
    configuration.
    """
    return _ranges(cve, vendor, cpe_product, watched)[0]


def _note_for(span: Range) -> str:
    if span.fixed_version:
        return f"NVD states the fix is in {span.fixed_version}"
    if span.end is not None and span.end_inclusive:
        return (f"last affected version {span.end}; NVD does not state which "
                f"release fixed it")
    return "no fixed version stated"


def affects(payload: dict, *, version: str, vendor: str,
            cpe_product: str | None = None) -> list[Hit]:
    """The CVEs in an NVD payload that affect `version`, worst first.

    An unscored CVE sorts last rather than as a zero: no score is not a low
    score, and it is the state 708 of the 806 CVEs a keyword scan for Chrome
    returned were in.
    """
    hits: list[Hit] = []
    for item in payload.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        for span in ranges_in(cve, vendor=vendor, cpe_product=cpe_product):
            # A range with conditions says "affected, if": not a hit
            if span.conditions or not span.contains(version):
                continue
            score, cvss_version, severity = _score_of(cve)
            description = next((d.get("value", "") for d in cve.get("descriptions") or []
                                if isinstance(d, dict) and d.get("lang") == "en"), "")
            hits.append(Hit(
                cve=str(cve.get("id", "")),
                score=score,
                cvss_version=cvss_version,
                severity=severity,
                published=str(cve.get("published", ""))[:10],
                fixed_version=span.fixed_version,
                affected_range=span.describe(),
                note=_note_for(span),
                description=description,
            ))
            # One CVE is counted once, however many of its nodes match.
            break
    return sorted(hits, key=lambda hit: (hit.score is not None, hit.score or 0.0), reverse=True)


def _highest_fix(fixed_versions) -> str | None:
    candidates = [(parts, fixed) for fixed in fixed_versions
                  if fixed and (parts := _parts(fixed)) is not None]
    if not candidates:
        return None
    return max(candidates, key=lambda pair: pair[0])[1]


def target_version(hits: list[Hit]) -> str | None:
    """The highest fix any of them declares: where to go to close what can be
    closed with one update. None when nobody declares one — and then no number
    is invented."""
    return _highest_fix(hit.fixed_version for hit in hits)


def closed_by(fixed_versions) -> tuple[str | None, int]:
    """(the update to take, how many of these it closes), from the fixed
    versions of the CVEs that affect a version — None where NVD states none.

    A CVE without a stated fix is never counted as closed: NVD naming its last
    affected release says nothing about which one is sound.
    """
    fixes = list(fixed_versions)
    target = _highest_fix(fixes)
    goal = _parts(target) if target is not None else None
    if goal is None:
        return target, 0
    closed = 0
    for fixed in fixes:
        fix = _parts(fixed) if fixed else None
        if fix is None:
            continue
        pair = _comparable(fix, goal)
        if pair is not None and pair[0] <= pair[1]:
            closed += 1
    return target, closed


def summarise(payload: dict, *, version: str, vendor: str,
              cpe_product: str | None = None) -> Summary:
    """What a report prints: how many, how bad, and what one update closes.

    `closed_by_target` and `unresolved` are separate numbers because they answer
    different questions. The ones left open are open because NVD does not state
    where they were fixed, not because the update is insufficient — and a single
    "3 of 10" without that distinction invites the opposite reading.
    """
    hits = affects(payload, version=version, vendor=vendor, cpe_product=cpe_product)
    target, closed = closed_by(hit.fixed_version for hit in hits)
    scores = [hit.score for hit in hits if hit.score is not None]
    return Summary(
        version=version,
        total=len(hits),
        worst=max(scores) if scores else None,
        target=target,
        closed_by_target=closed,
        unresolved=len(hits) - closed,
        caveat=CAVEAT,
        hits=tuple(hits),
    )


# ─── One CVE found by name, judged against the installed version ─────────────

AFFECTED = "affected"
NOT_AFFECTED = "not affected"
NOT_EVALUABLE = "not evaluable"


@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str
    fixed_version: str | None = None


def judge(record: dict, *, version: str, vendor: str, cpe_product: str,
          watched: Cpe | None = None) -> Verdict:
    """The verdict on one scan record for the installed `version` (DESIGN §5.3).

    The record carries NVD's `configurations` when NVD returned it — an empty
    list when NVD has not analysed the CVE yet — and no such key when it came
    from another source alone. Only a statement NVD made about this product
    decides: anything short of that is "not evaluable", never "not affected".

    Nor "affected": a range that contains the version but holds only on a
    platform, or for an update or edition, the watched CPE (`watched`) does not
    name makes the CVE "not evaluable", with the condition in the reason. The
    watchlist knows the version, not the operating system: Chrome on Windows
    was "affected" by a CVE NVD lists for Chrome on Android only.
    """
    configurations = record.get("configurations")
    if configurations is None:
        return Verdict(NOT_EVALUABLE, "NVD's record of it was not part of this scan")
    if not isinstance(configurations, list) or not configurations:
        # NVD has not analysed it yet: the CNA's own record, when the scan
        # brought it (cve_org.py), is what there is to go on.
        statement = record.get("cna_statement")
        if isinstance(statement, dict):
            return judge_cna(statement, version=version, vendor=vendor, cpe_product=cpe_product,
                             watched=watched)
        return Verdict(NOT_EVALUABLE, "NVD has not yet stated which products it affects")

    spans, excluded = _ranges({"configurations": configurations}, vendor, cpe_product, watched)
    if not spans:
        if excluded:
            return Verdict(NOT_AFFECTED, f"NVD lists {vendor}:{cpe_product} only with an update or "
                                         f"edition other than the one the watched CPE names")
        return Verdict(NOT_AFFECTED, f"NVD lists the products it affects, and "
                                     f"{vendor}:{cpe_product} is not among them")
    conditional = None
    for span in spans:
        if span.contains(version):
            if not span.conditions:
                return Verdict(AFFECTED, _note_for(span), span.fixed_version)
            conditional = conditional or span
    if conditional is not None:
        return Verdict(NOT_EVALUABLE, f"NVD lists it as affecting {version} only "
                                      f"{' and '.join(conditional.conditions)}, which the "
                                      f"watchlist does not record")

    stated = "; ".join(span.describe() for span in spans)
    if not all(span.comparable(version) for span in spans):
        return Verdict(NOT_EVALUABLE, f"NVD's affected versions ({stated}) cannot be "
                                      f"compared with {version}")
    return Verdict(NOT_AFFECTED, f"NVD states the affected versions ({stated}); "
                                 f"{version} is not among them")


# ─── The CNA's statement, while NVD has not analysed the CVE ─────────────────
#
# CVE JSON 5 (`containers.cna.affected`), as CVE.org serves it. Vendor and
# product are free text there, sometimes with CPEs beside them, and each version
# entry has a status of its own; `defaultStatus` covers the versions no entry
# names, and CVE JSON 5 reads its absence as "unknown". The reading below only
# concludes what the vendor stated about this product and this version.

# A pre-release as a bound of a range: `9.0.0.M1`, `10.1.0-M1`, `2.0.0-rc.1`.
# For an installed *release* it stands for its release: a release is at or
# after X-M1 exactly when it is at or after X, and before X-M1 (or at it) exactly
# when it is before X. An installed pre-release is not a version here at all.
_PRE_RELEASE = re.compile(r"^(\d+(?:\.\d+)*)[-.](?:alpha|beta|pre|dev|rc|m|a|b)\.?\d*$", re.IGNORECASE)

# A range's `version` that means "from the first one", with `lessThan` beside it.
_FROM_THE_FIRST = {"0", "*"}

# An end that is a whole branch: `115.*`, `5.10.*`. The CVE JSON 5 schema
# defines it: a version pattern may end in `*`, "indicating an arbitrarily large
# number in the version ordering", so `{version: 1.0, lessThan: 1.*}` is the
# entire 1.x branch from 1.0 on, with `lessThan` and `lessThanOrEqual` alike.
_BRANCH = re.compile(r"^(\d+(?:\.\d+)*)\.\*$")


def _name(text: str) -> str:
    """A vendor or product name reduced to words joined by `_`, the way CPE
    writes them: "Apache Tomcat" → apache_tomcat, `notepad\\+\\+` → notepad."""
    return re.sub(r"[^a-z0-9]+", "_", text.replace("\\", "").lower()).strip("_")


def _cpe_names(text: str) -> tuple[str, str, str] | None:
    """(vendor, product, version) of a CPE in either the 2.3 or the 2.2 form."""
    if text.startswith("cpe:2.3:"):
        fields = split_fields(text)
        return (fields[3], fields[4], fields[5]) if len(fields) >= 6 else None
    if text.startswith("cpe:/"):
        parts = [unquote(part) for part in text[len("cpe:/"):].split(":")]
        return (parts[1], parts[2], parts[3] if len(parts) > 3 else "*") if len(parts) >= 3 else None
    return None


def _covers(cpe_version: str, version: str) -> bool:
    """Whether the version a CPE names takes in the installed one: any version
    for `*`, and `9` for 9.4 — Red Hat names RHEL by its major version."""
    return cpe_version in WILDCARDS or version == cpe_version or version.startswith(cpe_version + ".")


def _names_the_product(entry: dict, vendor: str, product: str, version: str) -> bool:
    """Whether an `affected` entry is about the watched vendor and product.

    By its `cpes` when it has any, and then only by them. Otherwise by name:
    the vendor's text has to be the CPE's vendor (or contain it as a word), and
    the product, less the vendor's words in front, the CPE's product: "Apache
    Tomcat" is tomcat, "Apache Tomcat Native" is not.
    """
    cpes = [text for text in entry.get("cpes") or [] if isinstance(text, str)]
    if cpes:
        return any(found is not None and _name(found[0]) == _name(vendor)
                   and _name(found[1]) == _name(product) and _covers(found[2], version)
                   for found in map(_cpe_names, cpes))
    said_vendor, said_product = entry.get("vendor"), entry.get("product")
    if not isinstance(said_vendor, str) or not isinstance(said_product, str):
        return False
    vendor_words = _name(said_vendor).split("_")
    if _name(vendor) not in {_name(said_vendor), *vendor_words} \
            and _name(vendor).replace("_", "") != _name(said_vendor).replace("_", ""):
        return False
    product_words = _name(said_product).split("_")
    while len(product_words) > 1 and product_words[0] in vendor_words:
        product_words.pop(0)
    return _name(product) in {_name(said_product), "_".join(product_words)}


def _bound(text: object) -> tuple[_Version | None, bool]:
    """The bound as a version, and whether it was a pre-release read as its release."""
    parts = _parts(text)
    if parts is None and isinstance(text, str):
        found = _PRE_RELEASE.match(text.strip())
        if found:
            return _parts(found.group(1)), True
    return parts, False


def _branch(end: object) -> _Version | None:
    """The prefix of a branch bound (`115.*` -> 115), or None when the end is not one."""
    found = _BRANCH.match(end.strip()) if isinstance(end, str) else None
    return _parts(found.group(1)) if found else None


def _within(have: _Version, span: dict) -> bool | None:
    """Whether one of the CNA's version entries contains the version: True,
    False, or None when it cannot be told (another scheme, git commits)."""
    if span.get("versionType") == "git":
        return None
    start = span.get("version")
    end = span.get("lessThan", span.get("lessThanOrEqual"))
    if end is None:
        exact = _parts(start)
        pair = _comparable(have, exact) if exact is not None else None
        return None if pair is None else pair[0] == pair[1]
    undecided = False
    prefix = _branch(end)
    if prefix is not None:
        # Past the branch only when the leading numbers are past its prefix:
        # 115.99.3 is in 115.*, 116.0 is not, 115 itself is 115.0, and 1.1.1a
        # is in 1.1.1.*.
        numbers = [number for number, _ in have] + [0] * len(prefix)
        if _comparable(have, prefix) is None:
            undecided = True
        elif numbers[:len(prefix)] > [number for number, _ in prefix]:
            return False
    elif end != "*":
        limit, pre_release = _bound(end)
        # `<= 11.0.0-M3` holds for a release exactly when `< 11.0.0` does
        inclusive = "lessThan" not in span and not pre_release
        pair = _comparable(have, limit) if limit is not None else None
        if pair is None:
            undecided = True
        elif pair[0] > pair[1] or (not inclusive and pair[0] == pair[1]):
            return False
    if start not in _FROM_THE_FIRST:
        limit, _ = _bound(start)
        pair = _comparable(have, limit) if limit is not None else None
        if pair is None:
            undecided = True
        elif pair[0] < pair[1]:
            return False
    return None if undecided else True


def _stated(span: dict) -> str:
    start, end = span.get("version"), span.get("lessThan", span.get("lessThanOrEqual"))
    if end is None:
        return f"only {start}"
    bounds = [] if start in _FROM_THE_FIRST else [f">= {start}"]
    if end != "*":
        bounds.append(f"{'<' if 'lessThan' in span else '<='} {end}")
    return " and ".join(bounds) or "every version"


def _entry_verdict(entry: dict, have: _Version, version: str, cna: str) -> Verdict:
    """The verdict one `affected` entry of the CNA gives for the version."""
    spans = [span for span in entry.get("versions") or [] if isinstance(span, dict)]
    says = f"{cna}, the CNA,"
    pending = "NVD has not analysed it yet"
    doubt: str | None = None
    cleared = False
    for span in spans:
        status, inside = span.get("status"), _within(have, span)
        if status == "affected" and inside:
            end = span.get("lessThan")
            if end is not None and end != "*":
                return Verdict(AFFECTED, f"{says} states the fix is in {end}; {pending}", end)
            if span.get("lessThanOrEqual") not in (None, "*"):
                return Verdict(AFFECTED, f"last affected version {span['lessThanOrEqual']} according to "
                                         f"{says} which does not state which release fixed it; {pending}")
            return Verdict(AFFECTED, f"{says} lists {version} as affected ({_stated(span)}) and states "
                                     f"no fixed version; {pending}")
        if status == "unaffected" and inside:
            cleared = True
        elif status not in ("affected", "unaffected") and inside is not False:
            doubt = doubt or f"{says} states it does not know whether {version} is affected; {pending}"
        elif inside is None:
            doubt = doubt or (f"{says} states versions ({_stated(span)}) that cannot be compared "
                              f"with {version}; {pending}")
    if doubt is not None:
        return Verdict(NOT_EVALUABLE, doubt)
    if cleared:
        return Verdict(NOT_AFFECTED, f"{says} states {version} is not affected; {pending}")
    default = entry.get("defaultStatus")
    stated = "; ".join(_stated(span) for span in spans if span.get("status") == "affected")
    if default == "unaffected":
        listed = f"the affected versions ({stated})" if stated else "no affected version"
        return Verdict(NOT_AFFECTED, f"{says} lists {listed}; {version} is not among them. {pending}")
    if default == "affected":
        return Verdict(AFFECTED, f"{says} lists every version not otherwise named as affected and "
                                 f"states no fixed version; {pending}")
    return Verdict(NOT_EVALUABLE, f"{says} lists the affected versions ({stated or 'none'}) and does not "
                                  f"say the others are unaffected; {pending}")


def judge_cna(statement: dict, *, version: str, vendor: str, cpe_product: str,
              watched: Cpe | None = None) -> Verdict:
    """The verdict on a CVE NVD has not analysed, from its CNA's record.

    `statement` is what `cve_org.statement_of` keeps: the CNA's short
    name and its `affected` entries. Several entries may name the product: one
    that finds the version affected decides; then one that cannot tell; only
    when every one of them clears the version is it "not affected".
    """
    cna = str(statement.get("cna") or "the CNA")
    entries = [entry for entry in statement.get("affected") or [] if isinstance(entry, dict)]
    if watched is not None and any(watched.field(index) not in WILDCARDS for index in _FIELDS):
        return Verdict(NOT_EVALUABLE, f"NVD has not yet stated which products it affects, and the record "
                                      f"of {cna}, the CNA, does not tell updates or editions apart")
    mine = [entry for entry in entries if _names_the_product(entry, vendor, cpe_product, version)]
    if not mine:
        return Verdict(NOT_EVALUABLE, f"NVD has not yet stated which products it affects, and the record "
                                      f"of {cna}, the CNA, does not name {vendor}:{cpe_product}")
    have = _parts(version)
    if have is None:
        return Verdict(NOT_EVALUABLE, f"{version} cannot be compared with the versions {cna}, the CNA, lists")
    verdicts = [_entry_verdict(entry, have, version, cna) for entry in mine]
    for status in (AFFECTED, NOT_EVALUABLE):
        found = next((verdict for verdict in verdicts if verdict.status == status), None)
        if found is not None:
            return found
    return verdicts[0]


def mark(records: list[dict], installed: tuple[str, str, str] | None,
         watched: Cpe | None = None) -> None:
    """Give each scan record its verdict for `installed` — (version, vendor,
    product), or None for an entry matched by name — and take NVD's
    configurations off it, which nothing after the verdict reads. `watched` is
    the entry's CPE, whose update and edition fields the verdict reads too.

    The one place the CLI and the API judge, so the two cannot disagree. The
    record keeps the version it was judged for, which is what lets a stored
    verdict be told apart from one about a version no longer installed.
    """
    for record in records:
        if installed is not None:
            version, vendor, product = installed
            verdict = judge(record, version=version, vendor=vendor, cpe_product=product, watched=watched)
            record.update(verdict=verdict.status, verdict_reason=verdict.reason,
                          verdict_fixed_version=verdict.fixed_version, judged_version=version)
        record.pop("configurations", None)
        record.pop("cna_statement", None)
