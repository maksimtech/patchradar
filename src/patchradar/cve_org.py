"""What the CNA that published a CVE says it affects, from CVE.org.

Every CVE is published by a CNA, often the vendor itself (Apache for Tomcat, Red
Hat for its products), and its record on CVE.org (CVE JSON 5) already lists the
affected products and versions in `containers.cna.affected`. NVD adds its own
`configurations` weeks later, and until then a scan could only call the CVE "not
evaluable" for an installed version. This asks CVE.org for the CNA's record of
exactly those CVEs — the ones NVD has not analysed yet, for a watchlist entry
that can be judged — so `affected.judge` can read the vendor's statement in the
gap (docs/DESIGN.md §5.3).

One GET per CVE, and the request carries nothing but the CVE's identifier in the
path. Only identifiers of the form CVE-YYYY-NNNN… are sent: the ids come from
other sources, and one of them is not a reason to put arbitrary text in a URL.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Awaitable, Callable

import httpx

from patchradar.collectors.errors import BAD_PAYLOAD, CollectorError, from_http_error

logger = logging.getLogger(__name__)

CVE_ORG_API = "https://cveawg.mitre.org/api/cve/"
SOURCE = "CVE.org"

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")

# CVE.org publishes no rate limit for reading records, so the requests are
# spaced as a keyless client is asked to space them at NVD: five per thirty
# seconds. Only CVEs NVD has not analysed are asked about, and only for entries
# with a version and a CPE, which keeps the count small.
DELAY_SECONDS = 30 / 5

# When the last request to CVE.org was sent, on the monotonic clock, by any call
# in this process: a watchlist of ten is one client, as at NVD.
_last_request_at: float | None = None


def _monotonic() -> float:
    """The clock the pacing reads. Its own function so a test can stop it."""
    return time.monotonic()


async def _pace(seconds: float) -> None:
    """Wait between two requests. Its own function so that tests can replace it."""
    await asyncio.sleep(seconds)


def statement_of(document: object) -> dict | None:
    """The CNA's statement in a CVE JSON 5 record: who made it and the
    `affected` list as written, or None when the record makes none (a rejected
    CVE, an error answer)."""
    if not isinstance(document, dict):
        return None
    containers = document.get("containers")
    cna = containers.get("cna") if isinstance(containers, dict) else None
    if not isinstance(cna, dict):
        return None
    affected = cna.get("affected")
    if not isinstance(affected, list) or not affected:
        return None
    provider = cna.get("providerMetadata")
    name = provider.get("shortName") if isinstance(provider, dict) else None
    return {"cna": name if isinstance(name, str) and name else "the CNA",
            "affected": [entry for entry in affected if isinstance(entry, dict)]}


async def statements_for(
    cve_ids: list[str], *,
    wait: Callable[[float], Awaitable[None]] | None = None,
) -> tuple[dict[str, dict], int, CollectorError | None]:
    """The CNA's statement for each of these CVEs that CVE.org has one for.

    Returns the statements by CVE id, how many ids were never asked about, and
    the failure that stopped the requests, if any. An id CVE.org does not know
    (404) simply gives nothing, and is not a failure.
    """
    global _last_request_at
    sleep = wait or _pace
    found: dict[str, dict] = {}
    wanted = [cve_id for cve_id in cve_ids if _CVE_ID.match(cve_id)]
    async with httpx.AsyncClient(timeout=30.0) as client:
        for asked, cve_id in enumerate(wanted):
            if _last_request_at is not None:
                remaining = DELAY_SECONDS - (_monotonic() - _last_request_at)
                if remaining > 0:
                    await sleep(remaining)
            _last_request_at = _monotonic()
            try:
                response = await client.get(CVE_ORG_API + cve_id)
                if response.status_code == 404:
                    continue
                response.raise_for_status()
                document = response.json()
            except httpx.HTTPError as exc:
                return found, len(wanted) - asked, from_http_error(SOURCE, exc)
            except ValueError:
                return found, len(wanted) - asked, CollectorError(SOURCE, BAD_PAYLOAD,
                                                                  status=response.status_code)
            statement = statement_of(document)
            if statement is not None:
                found[cve_id] = statement
    return found, 0, None


async def with_cna_statements(records: list[dict]) -> tuple[list[dict], int, CollectorError | None]:
    """`records`, with the CNA's statement on each one NVD has not analysed.

    Those are the records whose `configurations` is an empty list: NVD answered
    and has not said which products the CVE affects. A record without the key
    is not asked about — NVD's record of it is missing, which is a different
    gap, and the verdict says so. Returns the records, how many CVEs could not
    be asked about, and the failure that stopped it, if any.
    """
    unanalysed = [str(r["id"]) for r in records if r.get("configurations") == [] and r.get("id")]
    if not unanalysed:
        return records, 0, None
    found, unasked, failure = await statements_for(unanalysed)
    for record in records:
        statement = found.get(str(record.get("id")))
        if statement is not None:
            record["cna_statement"] = statement
    return records, unasked, failure
