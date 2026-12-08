"""
PatchRadar — the scan asks CVE.org for the CNA's record of what NVD has not analysed

`test_affected_cna.py` is about reading the CNA's statement; this is about getting
it. For an entry with a version and a CPE, each CVE NVD returned with no
`configurations` yet is asked for at https://cveawg.mitre.org/api/cve/<id>, one
request per CVE, paced, with nothing but the id in the path. The verdict then
comes from the vendor's statement, and a CVE.org that cannot be reached leaves
the CVE not evaluable, with the scan saying so.

CVE.org answers from the recording of CVE-2025-24813 (Apache Tomcat, 2026-12-08).
NVD's keyword answer is **derived**: the same CVE in NVD's shape, as NVD returns
a CVE it has not analysed (`vulnStatus: Awaiting Analysis`, no
`configurations`); NVD analysed this one long ago, and no recording of the
state it was in before exists.
"""
from __future__ import annotations

import json
import pathlib

import httpx
import pytest
import respx
from typer.testing import CliRunner

from patchradar import cli, cve_org
from patchradar.api import main as api_main
from patchradar.collectors import msrc, nvd
from patchradar.cpe import parse_cpe
from patchradar.db import database

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
TOMCAT_CNA = json.loads((FIXTURES / "cve_org_cve_2025_24813_excerpt.json").read_text(encoding="utf-8"))
NVD_EMPTY = json.loads((FIXTURES / "nvd_no_results.json").read_text(encoding="utf-8"))
TOMCAT_CPE = "cpe:2.3:a:apache:tomcat"
CVE_ID = "CVE-2025-24813"
CVE_URL = cve_org.CVE_ORG_API + CVE_ID
# Taken before conftest replaces it for every test
REAL_PACE = cve_org._pace

NVD_UNANALYSED = {
    "resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "format": "NVD_CVE", "version": "2.0",
    "timestamp": "2025-03-10T18:00:00.000",
    "vulnerabilities": [{"cve": {
        "id": CVE_ID, "published": "2025-03-10T17:15:35.067", "lastModified": "2025-03-10T17:15:35.067",
        "vulnStatus": "Awaiting Analysis",
        "descriptions": [{"lang": "en", "value": "Path Equivalence in Apache Tomcat (derived for tests)."}],
        "metrics": {}, "references": [],
    }}],
}


@pytest.fixture
def cve_org_offline_by_default():
    """Undo the suite-wide stand-in: this file is about making the request."""


def upstream(router, *, cna=None):
    router.get(url__startswith=nvd.NVD_API, params__contains={"keywordSearch": "tomcat"}).mock(
        return_value=httpx.Response(200, json=NVD_UNANALYSED))
    router.get(url__startswith=nvd.NVD_API, params__contains={"hasKev": ""}).mock(
        return_value=httpx.Response(200, json=NVD_EMPTY))
    router.get(url__startswith=msrc.MSRC_API).mock(return_value=httpx.Response(404))
    asked = router.get(CVE_URL).mock(return_value=cna or httpx.Response(200, json=TOMCAT_CNA))
    router.route().mock(return_value=httpx.Response(503))       # Debian, for the API
    return asked


# ─── cve_org.statements_for ──────────────────────────────────────────────────

async def test_cve_org_is_asked_by_id_in_the_path_and_nothing_else():
    with respx.mock() as router:
        asked = router.get(CVE_URL).mock(return_value=httpx.Response(200, json=TOMCAT_CNA))
        found, unasked, failure = await cve_org.statements_for([CVE_ID])

    assert found[CVE_ID]["cna"] == "apache"
    assert (unasked, failure) == (0, None)
    request = asked.calls.last.request
    assert str(request.url) == CVE_URL
    assert request.content == b""


async def test_an_id_cve_org_does_not_know_gives_nothing():
    with respx.mock() as router:
        router.get(url__startswith=cve_org.CVE_ORG_API).mock(return_value=httpx.Response(404))
        assert await cve_org.statements_for(["CVE-2026-00001"]) == ({}, 0, None)


async def test_what_is_not_a_cve_id_is_never_put_in_the_url():
    with respx.mock(assert_all_called=False) as router:
        anything = router.route().mock(return_value=httpx.Response(200, json=TOMCAT_CNA))
        found = await cve_org.statements_for(["../users", "CVE-2025-24813/../x", "GHSA-xxxx-yyyy-zzzz"])

    assert found == ({}, 0, None)
    assert anything.call_count == 0


async def test_a_failure_stops_the_requests_and_counts_what_was_not_asked():
    with respx.mock(assert_all_called=False) as router:
        router.get(CVE_URL).mock(return_value=httpx.Response(200, json=TOMCAT_CNA))
        router.get(cve_org.CVE_ORG_API + "CVE-2026-00002").mock(return_value=httpx.Response(503))
        later = router.get(cve_org.CVE_ORG_API + "CVE-2026-00003").mock(return_value=httpx.Response(200, json={}))
        found, unasked, failure = await cve_org.statements_for([CVE_ID, "CVE-2026-00002", "CVE-2026-00003"])

    assert list(found) == [CVE_ID]
    assert unasked == 2
    assert (failure.source, failure.reason, failure.status) == ("CVE.org", "server_error", 503)
    assert later.call_count == 0


async def test_the_requests_are_paced(monkeypatch):
    waited: list[float] = []

    async def write_down(seconds):
        waited.append(seconds)

    monkeypatch.setattr(cve_org, "_monotonic", lambda: 1000.0)
    with respx.mock() as router:
        router.get(url__startswith=cve_org.CVE_ORG_API).mock(return_value=httpx.Response(404))
        await cve_org.statements_for(["CVE-2026-00001", "CVE-2026-00002", "CVE-2026-00003"], wait=write_down)

    assert waited == [cve_org.DELAY_SECONDS, cve_org.DELAY_SECONDS]


# ─── which records are asked about ───────────────────────────────────────────

async def test_only_what_nvd_has_not_analysed_is_asked_about():
    records = [{"id": CVE_ID, "configurations": []},
               {"id": "CVE-2026-00002", "configurations": [{"nodes": []}]},
               {"id": "CVE-2026-00003"}]
    with respx.mock() as router:
        asked = router.get(CVE_URL).mock(return_value=httpx.Response(200, json=TOMCAT_CNA))
        records, unasked, failure = await cve_org.with_cna_statements(records)

    assert asked.call_count == 1
    assert records[0]["cna_statement"]["cna"] == "apache"
    assert "cna_statement" not in records[1] and "cna_statement" not in records[2]


# ─── the CLI scan ────────────────────────────────────────────────────────────

def _scan(version="9.0.98", cpe=TOMCAT_CPE):
    runner = CliRunner()
    added = ["add", "tomcat"] + (["--version", version] if version else []) + (["--cpe", cpe] if cpe else [])
    assert runner.invoke(cli.app, added).exit_code == 0
    result = runner.invoke(cli.app, ["scan", "tomcat", "--days", "7", "--all"], env={"COLUMNS": "250"})
    assert result.exit_code == 0, result.output
    return " ".join(result.output.split())


def test_a_cve_nvd_has_not_analysed_is_judged_on_the_vendor_s_record():
    with respx.mock(assert_all_called=False) as router:
        asked = upstream(router)
        out = _scan()

    assert asked.call_count == 1
    assert "affecting 9.0.98: 1; not evaluable: 0" in out


def test_the_vendor_s_record_clears_a_version_outside_its_ranges():
    with respx.mock(assert_all_called=False) as router:
        upstream(router)
        out = _scan(version="9.0.99")

    assert "affecting 9.0.99: 0; not evaluable: 0; not affecting it: 1" in out


def test_an_entry_matched_by_name_does_not_ask_cve_org():
    with respx.mock(assert_all_called=False) as router:
        asked = upstream(router)
        _scan(version=None, cpe=None)

    assert asked.call_count == 0


def test_when_cve_org_cannot_be_asked_the_cve_stays_not_evaluable_and_the_scan_says_so():
    with respx.mock(assert_all_called=False) as router:
        upstream(router, cna=httpx.Response(503))
        out = _scan()

    assert "affecting 9.0.98: 0; not evaluable: 1" in out
    assert "CVE.org could not be asked about 1 CVE" in out


# ─── the API scan ────────────────────────────────────────────────────────────

async def _tomcat_entry():
    await database.add_to_watchlist("tomcat")
    await database.set_installed("tomcat", version="9.0.98", cpe=parse_cpe(TOMCAT_CPE))
    [entry] = await database.get_watch_entries()
    return entry


async def test_the_api_judges_on_the_vendor_s_record_too():
    entry = await _tomcat_entry()
    verdicts: dict = {}
    with respx.mock(assert_all_called=False) as router:
        upstream(router)
        await api_main._scan_one("tomcat", 7, [], entry, verdicts)

    assert verdicts == {"tomcat": {"affected": 1, "not evaluable": 0, "not affected": 0}}


async def test_the_api_lists_cve_org_refusing_among_its_errors():
    entry = await _tomcat_entry()
    errors: list[dict] = []
    with respx.mock(assert_all_called=False) as router:
        upstream(router, cna=httpx.Response(503))
        await api_main._scan_one("tomcat", 7, errors, entry, {})

    assert {"software": "tomcat", "source": "CVE.org", "reason": "server_error", "status": 503} in errors


async def test_an_answer_that_is_not_json_is_a_bad_payload():
    with respx.mock() as router:
        router.get(CVE_URL).mock(return_value=httpx.Response(200, text="<html>maintenance</html>"))
        found, unasked, failure = await cve_org.statements_for([CVE_ID])

    assert (found, unasked) == ({}, 1)
    assert (failure.source, failure.reason) == ("CVE.org", "bad_payload")


async def test_a_record_with_no_statement_gives_nothing():
    rejected = {"cveMetadata": {"cveId": CVE_ID, "state": "REJECTED"},
                "containers": {"cna": {"rejectedReasons": []}}}
    with respx.mock() as router:
        router.get(CVE_URL).mock(return_value=httpx.Response(200, json=rejected))
        assert await cve_org.statements_for([CVE_ID]) == ({}, 0, None)


def test_a_statement_needs_a_cna_container():
    assert cve_org.statement_of([]) is None
    assert cve_org.statement_of({"containers": {}}) is None


async def test_a_request_long_after_the_last_one_waits_for_nothing(monkeypatch):
    waited: list[float] = []

    async def write_down(seconds):
        waited.append(seconds)

    clock = iter([0.0, 100.0, 100.0])
    monkeypatch.setattr(cve_org, "_monotonic", lambda: next(clock))
    with respx.mock() as router:
        router.get(url__startswith=cve_org.CVE_ORG_API).mock(return_value=httpx.Response(404))
        await cve_org.statements_for(["CVE-2026-00001", "CVE-2026-00002"], wait=write_down)

    assert waited == []


async def test_the_wait_is_spent_sleeping(monkeypatch):
    slept: list[float] = []

    async def fake_sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr(cve_org.asyncio, "sleep", fake_sleep)
    await REAL_PACE(2.5)

    assert slept == [2.5]


async def test_with_nothing_nvd_left_unanalysed_nobody_is_asked():
    records = [{"id": CVE_ID, "configurations": [{"nodes": []}]}]
    with respx.mock(assert_all_called=False) as router:
        anything = router.route().mock(return_value=httpx.Response(200, json=TOMCAT_CNA))
        assert await cve_org.with_cna_statements(records) == (records, 0, None)

    assert anything.call_count == 0
