"""
PatchRadar — while NVD has not analysed a CVE, the vendor's own record decides (DESIGN §5.3)

A CVE is published by a CNA, often the vendor itself (Apache for Tomcat, Red Hat
for its products), and the CNA's record on CVE.org already says which versions it
affects. NVD adds its `configurations` weeks later, and until then every such CVE
was "not evaluable". Now the CNA's statement is read in that gap — and only in
that gap: once NVD has analysed the CVE, NVD's verdict stands.

The CNA's record is less regular than NVD's, so the reading is cautious:

- an entry is the watched product's only when its `cpes` name the same vendor and
  product, or, without `cpes`, when its vendor and its product (less the
  vendor's words) are the CPE's: "Apache Tomcat" is tomcat, "Apache Tomcat
  Native" is not;
- "affected" when an `affected` range contains the version, "fixed in X" only
  with `lessThan: X`;
- "not affected" only when the vendor says so for that version: an `unaffected`
  range, or no range containing it under `defaultStatus: unaffected`;
- everything else is "not evaluable", including an entry for another product:
  a name that does not match is never an absolution.

A pre-release bound (`9.0.0.M1`, `10.1.0-M1`) counts as its release for an
installed release, since a release is at or after `X-M1` exactly when it is at or
after `X`, and before `X-M1` exactly when it is before `X`; an installed
pre-release stays not evaluable.

The records are recordings of https://cveawg.mitre.org/api/cve/<id> made on
2026-12-08 and cut down as their `_derived` key says: CVE-2025-24813 (Apache
Tomcat, by the Apache CNA) and CVE-2024-3094 (xz, by the Red Hat CNA). A test
that needs a shape these two do not have changes a copy, and says so.
"""
from __future__ import annotations

import copy
import json
import pathlib

import pytest

from patchradar.affected import AFFECTED, NOT_AFFECTED, NOT_EVALUABLE, judge, mark
from patchradar.cpe import parse_cpe
from patchradar.cve_org import statement_of

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def _load(name: str) -> dict:
    document = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert "Nothing was changed" in document["_derived"]
    return document


TOMCAT = _load("cve_org_cve_2025_24813_excerpt.json")
XZ = _load("cve_org_cve_2024_3094_excerpt.json")


def record(document: dict, configurations=None) -> dict:
    """A scan record for a CVE NVD has not analysed, with the CNA's statement."""
    return {"id": document["cveMetadata"]["cveId"],
            "configurations": [] if configurations is None else configurations,
            "cna_statement": statement_of(document)}


def tomcat(version: str, document: dict = TOMCAT, product: str = "tomcat", watched=None):
    return judge(record(document), version=version, vendor="apache", cpe_product=product, watched=watched)


def tomcat_ranges(document: dict) -> list[dict]:
    return document["containers"]["cna"]["affected"][0]["versions"]


# ─── what is read of the record ──────────────────────────────────────────────

def test_the_statement_keeps_the_cna_and_what_it_says_is_affected():
    statement = statement_of(TOMCAT)

    assert statement["cna"] == "apache"
    assert statement["affected"][0]["product"] == "Apache Tomcat"


def test_a_record_without_affected_products_is_no_statement():
    rejected = {"cveMetadata": {"cveId": "CVE-2026-00001", "state": "REJECTED"},
                "containers": {"cna": {"providerMetadata": {"shortName": "apache"}, "rejectedReasons": []}}}

    assert statement_of(rejected) is None
    assert statement_of({"message": "not found"}) is None


# ─── Apache Tomcat, CVE-2025-24813 ───────────────────────────────────────────

def test_a_version_in_an_affected_range_is_affected_and_no_fix_is_invented():
    verdict = tomcat("9.0.98")

    assert verdict.status == AFFECTED
    # `lessThanOrEqual: 9.0.98` names the last affected release, not the fix
    assert verdict.fixed_version is None
    assert "last affected version 9.0.98" in verdict.reason
    assert "apache" in verdict.reason and "CNA" in verdict.reason
    assert "NVD has not analysed it yet" in verdict.reason


@pytest.mark.parametrize("version", ["9.0.0", "10.1.0", "11.0.0"])
def test_a_pre_release_start_counts_as_its_release(version):
    """`9.0.0.M1`, `10.1.0-M1`, `11.0.0-M1`: the release itself is in the range."""
    assert tomcat(version).status == AFFECTED


def test_a_pre_release_end_is_before_its_release():
    """Derived: the 11.0 range ending at `<= 11.0.0-M3`. A release is at or
    before 11.0.0-M3 exactly when it is before 11.0.0."""
    document = copy.deepcopy(TOMCAT)
    eleven = tomcat_ranges(document)[0]
    eleven.update(version="10.1.35", lessThanOrEqual="11.0.0-M3")

    assert tomcat("10.1.40", document).status == AFFECTED
    assert tomcat("11.0.0", document).status == NOT_AFFECTED


def test_an_installed_pre_release_is_not_evaluable():
    verdict = tomcat("11.0.0-M5")

    assert verdict.status == NOT_EVALUABLE
    assert "11.0.0-M5" in verdict.reason


@pytest.mark.parametrize("version", ["9.0.99", "10.1.35", "11.0.3", "8.5.101"])
def test_outside_every_range_with_unaffected_by_default_is_not_affected(version):
    verdict = tomcat(version)

    assert verdict.status == NOT_AFFECTED
    assert f"{version} is not among them" in verdict.reason
    assert "apache" in verdict.reason and "CNA" in verdict.reason


def test_a_version_the_vendor_does_not_know_about_is_not_evaluable():
    """10.0.0-M1 to 10.0.27 is `unknown` in the record: no verdict either way."""
    verdict = tomcat("10.0.20")

    assert verdict.status == NOT_EVALUABLE
    assert "does not know" in verdict.reason


def test_a_range_whose_start_cannot_be_ordered_is_not_evaluable_inside_it():
    """`3` to `8.5.0` is `unknown` too, and `3` is not comparable with 7.0.100."""
    assert tomcat("7.0.100").status == NOT_EVALUABLE


def test_an_entry_for_another_product_is_never_an_absolution():
    verdict = tomcat("1.3.1", product="tomcat_native")

    assert verdict.status == NOT_EVALUABLE
    assert "apache:tomcat_native" in verdict.reason


def test_the_vendor_has_to_match_too():
    verdict = judge(record(TOMCAT), version="9.0.98", vendor="vmware", cpe_product="tomcat")

    assert verdict.status == NOT_EVALUABLE


def test_less_than_is_the_fixed_version():
    """Derived: the 9.0 range rewritten as `lessThan: 9.0.99`."""
    document = copy.deepcopy(TOMCAT)
    nine = tomcat_ranges(document)[2]
    del nine["lessThanOrEqual"]
    nine["lessThan"] = "9.0.99"

    verdict = tomcat("9.0.50", document)

    assert verdict.status == AFFECTED
    assert verdict.fixed_version == "9.0.99"
    assert "states the fix is in 9.0.99" in verdict.reason
    assert tomcat("9.0.99", document).status == NOT_AFFECTED


def test_without_a_default_status_the_rest_is_not_evaluable():
    """Derived: CVE JSON 5 reads a missing `defaultStatus` as unknown."""
    document = copy.deepcopy(TOMCAT)
    del document["containers"]["cna"]["affected"][0]["defaultStatus"]

    assert tomcat("9.0.99", document).status == NOT_EVALUABLE
    assert tomcat("9.0.98", document).status == AFFECTED


def test_an_unaffected_range_is_an_absolution_even_by_default_unknown():
    """Derived: no default, and 9.0.99 onwards declared unaffected."""
    document = copy.deepcopy(TOMCAT)
    entry = document["containers"]["cna"]["affected"][0]
    del entry["defaultStatus"]
    entry["versions"].append({"status": "unaffected", "version": "9.0.99", "lessThan": "10.0.0-M1",
                              "versionType": "semver"})

    verdict = tomcat("9.0.100", document)

    assert verdict.status == NOT_AFFECTED
    assert "9.0.100 is not affected" in verdict.reason


def test_git_commits_are_not_versions():
    """Derived: the 9.0 range written as commits, as some CNAs do."""
    document = copy.deepcopy(TOMCAT)
    entry = document["containers"]["cna"]["affected"][0]
    entry["versions"] = [{"status": "affected", "version": "a1b2c3d", "lessThan": "e4f5a6b", "versionType": "git"}]

    assert tomcat("9.0.98", document).status == NOT_EVALUABLE


def test_an_affected_default_with_no_range_is_affected_with_no_fix():
    """Derived: every version affected, nothing else said."""
    document = copy.deepcopy(TOMCAT)
    entry = document["containers"]["cna"]["affected"][0]
    entry["defaultStatus"] = "affected"
    entry["versions"] = []

    verdict = tomcat("9.0.98", document)

    assert verdict.status == AFFECTED
    assert verdict.fixed_version is None


def test_a_watched_update_or_edition_is_not_judged_on_the_vendor_s_record():
    """The CNA's record has no field for an update or an edition: an ESR or a
    beta cannot be told apart from the release, so it is not judged."""
    watched = parse_cpe("cpe:2.3:a:apache:tomcat:9.0.98:beta:*:*:*:*:*:*")

    assert tomcat("9.0.98", watched=watched).status == NOT_EVALUABLE


# ─── xz, CVE-2024-3094, as Red Hat published it ──────────────────────────────

def test_an_entry_with_cpes_is_matched_by_them_in_cpe_2_2_form():
    """`cpe:/o:redhat:enterprise_linux:9`: only the RHEL 9 entry applies to 9.4,
    and Red Hat lists no affected version of it."""
    verdict = judge(record(XZ), version="9.4", vendor="redhat", cpe_product="enterprise_linux")

    assert verdict.status == NOT_AFFECTED
    assert "redhat" in verdict.reason


def test_a_cpe_naming_another_major_version_does_not_apply():
    verdict = judge(record(XZ), version="11.0", vendor="redhat", cpe_product="enterprise_linux")

    assert verdict.status == NOT_EVALUABLE


def test_an_entry_naming_only_a_package_names_no_vendor():
    """The first entry is `packageName: xz` with no vendor or product: tukaani's
    xz is not named, so 5.6.1 is not evaluable rather than guessed."""
    verdict = judge(record(XZ), version="5.6.1", vendor="tukaani", cpe_product="xz")

    assert verdict.status == NOT_EVALUABLE
    assert "tukaani:xz" in verdict.reason


# ─── NVD first ───────────────────────────────────────────────────────────────

def test_once_nvd_has_analysed_it_nvd_s_verdict_stands():
    """Derived configurations: NVD says only < 9.0.50; the CNA says <= 9.0.98."""
    configurations = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{
        "vulnerable": True, "criteria": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
        "versionEndExcluding": "9.0.50", "matchCriteriaId": "00000000-0000-0000-0000-000000000000"}]}]}]

    verdict = judge(record(TOMCAT, configurations), version="9.0.98", vendor="apache", cpe_product="tomcat")

    assert verdict.status == NOT_AFFECTED
    assert verdict.reason.startswith("NVD states")


def test_without_a_statement_the_old_reason_stays():
    verdict = judge({"id": "CVE-2025-24813", "configurations": []},
                    version="9.0.98", vendor="apache", cpe_product="tomcat")

    assert verdict == judge({"id": "x", "configurations": []}, version="9.0.98", vendor="apache",
                            cpe_product="tomcat")
    assert verdict.reason == "NVD has not yet stated which products it affects"


def test_mark_takes_the_statement_off_the_record():
    records = [record(TOMCAT)]

    mark(records, ("9.0.98", "apache", "tomcat"))

    assert records[0]["verdict"] == AFFECTED
    assert "cna_statement" not in records[0]
    assert "configurations" not in records[0]


# ─── the other shapes CVE JSON 5 allows, on derived copies ───────────────────

def entry(**fields) -> dict:
    """A one-entry statement, as a CNA writing for Apache Tomcat could."""
    return {"cna": "apache", "affected": [{"vendor": "Apache Software Foundation", "product": "Apache Tomcat",
                                           **fields}]}


def judged(statement: dict, version: str):
    return judge({"id": "CVE-2026-00001", "configurations": [], "cna_statement": statement},
                 version=version, vendor="apache", cpe_product="tomcat")


def test_an_exact_affected_version_is_affected_and_only_that_one():
    statement = entry(defaultStatus="unaffected", versions=[{"status": "affected", "version": "9.0.98"}])

    verdict = judged(statement, "9.0.98")

    assert verdict.status == AFFECTED
    assert "lists 9.0.98 as affected (only 9.0.98)" in verdict.reason
    assert judged(statement, "9.0.97").status == NOT_AFFECTED


def test_an_exact_version_that_is_not_one_cannot_be_compared():
    statement = entry(defaultStatus="unaffected", versions=[{"status": "affected", "version": "n/a"}])

    verdict = judged(statement, "9.0.98")

    assert verdict.status == NOT_EVALUABLE
    assert "(only n/a) that cannot be compared" in verdict.reason


def test_from_the_first_version_up_to_a_fix():
    statement = entry(defaultStatus="unaffected",
                      versions=[{"status": "affected", "version": "0", "lessThan": "9.0.99", "versionType": "semver"}])

    assert judged(statement, "1.0").status == AFFECTED
    assert judged(statement, "9.0.99").status == NOT_AFFECTED


def test_from_a_version_onwards_with_no_end():
    statement = entry(defaultStatus="unaffected",
                      versions=[{"status": "affected", "version": "9.0.0", "lessThan": "*", "versionType": "semver"}])

    verdict = judged(statement, "11.0.3")

    assert verdict.status == AFFECTED
    assert verdict.fixed_version is None
    assert "(>= 9.0.0)" in verdict.reason
    assert judged(statement, "8.5.100").status == NOT_AFFECTED


def test_an_end_that_is_not_a_version_cannot_be_compared():
    statement = entry(defaultStatus="unaffected",
                      versions=[{"status": "affected", "version": "9.0.0", "lessThanOrEqual": "9.0.x"}])

    assert judged(statement, "9.0.50").status == NOT_EVALUABLE


def test_cpes_in_the_2_3_form_are_read_too():
    statement = {"cna": "apache", "affected": [{
        "vendor": "Apache Software Foundation", "product": "Tomcat 9",
        "cpes": ["not a cpe", "cpe:2.3:a:apache", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"],
        "defaultStatus": "unaffected",
        "versions": [{"status": "affected", "version": "9.0.0", "lessThanOrEqual": "9.0.98"}]}]}

    assert judged(statement, "9.0.98").status == AFFECTED
