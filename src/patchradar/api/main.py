import asyncio
import hmac
import ipaddress
import logging
import math
import os
import re
from collections.abc import Awaitable, Callable, MutableMapping
from contextlib import asynccontextmanager
from importlib.metadata import version as pkg_version
from pathlib import Path as FilePath
from typing import Any

import aiosqlite
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles

from patchradar.affected import AFFECTED, NOT_AFFECTED, NOT_EVALUABLE, mark, orderable
from patchradar.collectors.debian import fetch_cves as debian_fetch
from patchradar.collectors.errors import CollectorError
from patchradar.collectors.kev import fetch_cves as kev_fetch
from patchradar.collectors.msrc import fetch_cves as msrc_fetch
from patchradar.collectors.nvd import fetch_cves as nvd_fetch
from patchradar.collectors.nvd import with_records_for_the_rest
from patchradar.collectors.vuldb import api_key as vuldb_api_key
from patchradar.collectors.vuldb import fetch_cves as vuldb_fetch
from patchradar.cpe import CpeError, parse_cpe
from patchradar.cve_org import with_cna_statements
from patchradar.db.database import (
    WatchEntry,
    add_to_watchlist,
    get_cves,
    get_watch_entries,
    get_watchlist,
    init_db,
    remove_from_watchlist,
    set_installed,
)
from patchradar.epss import enrich as epss_enrich
from patchradar.names import SOFTWARE_NAME_MAX_LENGTH, SOFTWARE_NAME_PATTERN, normalise_software_name
from patchradar.priority import merge_by_cve, priority

logger = logging.getLogger("patchradar")

API_KEY_ENV = "PATCHRADAR_API_KEY"
API_KEY_HEADER = "X-API-Key"
SCAN_TIMEOUT_ENV = "PATCHRADAR_SCAN_TIMEOUT"
DEFAULT_SCAN_TIMEOUT = 600.0


def scan_timeout_from_env() -> float:
    """The scan deadline in seconds, or the default when the setting is not one.

    A value that was not a number ended the import of this module — the server
    did not start, with a ValueError about float() — and "0" or a negative one
    timed every scan out before its first request. Both now fall back, saying so.
    """
    raw = os.environ.get(SCAN_TIMEOUT_ENV)
    if not raw:
        return DEFAULT_SCAN_TIMEOUT
    try:
        seconds = float(raw)
    except ValueError:
        seconds = math.nan
    if not math.isfinite(seconds) or seconds <= 0:
        logger.warning("%s=%r is not a positive number of seconds; using %ss",
                       SCAN_TIMEOUT_ENV, raw, DEFAULT_SCAN_TIMEOUT)
        return DEFAULT_SCAN_TIMEOUT
    return seconds


SCAN_TIMEOUT_SECONDS = scan_timeout_from_env()

_api_key_header = APIKeyHeader(name=API_KEY_HEADER, auto_error=False)


def configured_api_key() -> str | None:
    """The API key, or None when auth is disabled.

    Read per-request rather than at import time so the key can be rotated
    without rebuilding the image. An empty value means "unset", never "the
    empty string is the key".
    """
    return os.environ.get(API_KEY_ENV) or None


async def require_api_key(provided: str | None = Depends(_api_key_header)) -> None:
    """Guard state-changing and network-expensive endpoints.

    When no key is configured the endpoints stay open, so local use is
    unchanged; the startup warning covers the exposed-port case.
    """
    expected = configured_api_key()
    if expected is None:
        return
    # Compared as bytes: on two str, compare_digest raises TypeError when either
    # holds a non-ASCII character, and one byte like \xe9 in the header was an
    # HTTP 500 instead of a 401.
    if provided is None or not hmac.compare_digest(provided.encode(), expected.encode()):
        raise HTTPException(
            status_code=401,
            detail=f"Missing or invalid {API_KEY_HEADER} header",
            headers={"WWW-Authenticate": API_KEY_HEADER},
        )


ALLOWED_HOSTS_ENV = "PATCHRADAR_ALLOWED_HOSTS"

# ASGI, spelt without importing Starlette, which is FastAPI's and not declared here.
Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

# The names a browser on this machine reaches the server by, whatever --host is.
_LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})

# A Host value, or the authority of an Origin: a name or an IPv4 address, or an
# IPv6 address in brackets, and an optional port. Nothing else — no userinfo,
# path or spaces — so what is matched is what a browser would have sent.
# Matched here rather than with urlsplit, which raises ValueError on brackets
# around something that is not an IPv6 address: a 500 for `Origin: http://[1.2]`.
_AUTHORITY_RE = re.compile(r"(?:(?P<name>[A-Za-z0-9._-]+)|\[(?P<ipv6>[0-9A-Fa-f:.]+)\])(?::(?P<port>[0-9]{1,5}))?")

# An Origin header as browsers serialise one (RFC 6454, 6.1).
_ORIGIN_RE = re.compile(r"(?P<scheme>https?)://(?P<authority>.+)")

_DEFAULT_PORTS = {"http": 80, "https": 443}


def _parse_authority(value: str) -> tuple[str, int | None] | None:
    """(host, port) of `name[:port]`, the host lower-cased and an address in its
    canonical form; None when the value is not one."""
    match = _AUTHORITY_RE.fullmatch(value)
    if match is None:
        return None
    port = int(match["port"]) if match["port"] else None
    if port is not None and port > 65535:
        return None
    if match["ipv6"] is not None:
        try:
            return ipaddress.IPv6Address(match["ipv6"]).compressed, port
        except ValueError:
            return None
    name = match["name"].lower()
    return _as_address(name) or name, port


def _as_address(value: str) -> str | None:
    """An IP address in its canonical form, or None when `value` is not one."""
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return None


def configured_hosts() -> list[tuple[str, int | None]]:
    """The extra names in PATCHRADAR_ALLOWED_HOSTS, comma-separated.

    `name` is answered on any port, `name:port` on that port only. An entry that
    is not a name — `*`, a URL — is ignored (the startup log says so), never
    read as "any host". Read per request, like the API key.
    """
    raw = os.environ.get(ALLOWED_HOSTS_ENV, "")
    entries = (_parse_authority(item.strip()) for item in raw.split(",") if item.strip())
    return [entry for entry in entries if entry is not None]


def _answers_to(host: str, port: int | None, scope: Scope) -> bool:
    """Whether this server, as reached by this connection, is `host:port`.

    The loopback names and the address the connection arrived on (uvicorn puts
    the socket's own address in the scope's `server`), on the port it arrived
    on or with no port; then the configured names. An address is taken from
    `server` only when it is one: DNS rebinding works through a name, and no
    answer of the attacker's makes a browser send an address it did not
    connect to.
    """
    for name, wanted in configured_hosts():
        if host == name and (wanted is None or port == wanted):
            return True
    own_address, own_port = scope.get("server") or (None, None)
    names = set(_LOOPBACK_NAMES)
    if isinstance(own_address, str) and (address := _as_address(own_address)):
        names.add(address)
    if host not in names:
        return False
    return port is None or own_port is None or port == own_port


def _origin_is_this_server(origin: str, request: Request) -> bool:
    """Whether an Origin header names this server, port included.

    Compared with the hosts the server answers to, not with the request's own
    Host: under DNS rebinding the browser makes the two equal, and behind a
    proxy that rewrites Host they differ for a legitimate page. The port is the
    origin's, or the scheme's default when it has none, so a page from
    http://localhost (port 80) is not this server on port 8000.
    """
    match = _ORIGIN_RE.fullmatch(origin)  # not "null", nor anything with a path
    authority = _parse_authority(match["authority"]) if match else None
    if match is None or authority is None:
        return False
    host, port = authority
    return _answers_to(host, port if port is not None else _DEFAULT_PORTS[match["scheme"]], request.scope)


# What a browser's Sec-Fetch-Site may say about a write it is allowed to send:
# the page came from this server, or the user started the request directly.
_OWN_FETCH_SITES = {"same-origin", "none"}


async def require_same_origin(request: Request) -> None:
    """Refuse a write a browser sends on behalf of another site.

    Without a key the write endpoints are open, and any page the user visits
    could POST to http://localhost:8000/api/watchlist/x or /api/scan: a request
    with no body is a "simple" one, so the browser sends it without a CORS
    preflight and only hides the answer — the write has already happened.

    Browsers say where a request comes from, in Sec-Fetch-Site and, on every
    cross-origin POST or DELETE, in Origin. Sec-Fetch-Site is preferred because
    it survives a reverse proxy that rewrites Host; Origin against the hosts the
    server answers to covers the browsers that predate it. A client that sends
    neither header is not a browser — curl, a script — and cannot be used for
    CSRF, so it is let through to the key check like before.

    "same-origin" is only as good as the origin: under DNS rebinding the
    attacker's page is same-origin with the name it rebinds, and so is its
    Origin. `require_known_host` refuses that name before any route runs.
    """
    site = request.headers.get("sec-fetch-site")
    if site is not None:
        if site in _OWN_FETCH_SITES:
            return
    else:
        origin = request.headers.get("origin")
        if origin is None or _origin_is_this_server(origin, request):
            return
    raise HTTPException(status_code=403, detail="Cross-site request refused")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan — replaces deprecated @app.on_event"""
    await init_db()
    if configured_api_key() is None:
        logger.warning(
            "%s is not set: /api/scan and the watchlist write endpoints are "
            "unauthenticated. Set it before exposing PatchRadar beyond localhost.",
            API_KEY_ENV,
        )
    ignored = [item.strip() for item in os.environ.get(ALLOWED_HOSTS_ENV, "").split(",")
               if item.strip() and _parse_authority(item.strip()) is None]
    if ignored:
        logger.warning("%s: ignoring %r, which are not host or host:port", ALLOWED_HOSTS_ENV, ignored)
    yield

app = FastAPI(title="PatchRadar", version=pkg_version("patchradar"), lifespan=lifespan)
app.mount("/static", StaticFiles(directory=FilePath(__file__).parent / "static"), name="static")


class RequireKnownHost:
    """Answer only to a Host this server is: every route, reads and /static too.

    DNS rebinding: a page on rebind.evil.example is served by the attacker,
    then the name is made to resolve to 127.0.0.1. The browser still counts the
    page and http://rebind.evil.example:8000 as one origin — Sec-Fetch-Site
    says same-origin, Origin equals Host — and lets the page read the answers.
    Only Host gives it away, and it was never looked at: the page could add to
    the watchlist and read it, the software installed and its versions.

    421 Misdirected Request (RFC 9110, 15.5.20) for a well-formed Host that is
    not this server: the request reached a server that will not answer for that
    target. 400 for a Host that is missing or not a host[:port] at all, as
    RFC 9112, 3.2 asks.

    Plain ASGI rather than `@app.middleware("http")`: a second one of those
    made the API benchmarks 14-18% slower (CodSpeed on this change).
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        raw = Request(scope).headers.get("host", "")
        authority = _parse_authority(raw)
        if authority is None:
            refusal = JSONResponse({"detail": "Missing or malformed Host header"}, status_code=400)
        elif not _answers_to(*authority, scope):
            logger.warning("refused a request for host %r: not one this server answers to (%s)",
                           raw[:100], ALLOWED_HOSTS_ENV)
            refusal = JSONResponse(
                {"detail": f"This server does not answer to that host; name it in {ALLOWED_HOSTS_ENV} if it should"},
                status_code=421,
            )
        else:
            await self.app(scope, receive, send)
            return
        await refusal(scope, receive, send)


# Added before `security_headers`, which therefore wraps it: the refusals carry
# the same headers as every other answer.
app.add_middleware(RequireKnownHost)


@app.middleware("http")
async def security_headers(request: Request, call_next) -> Response:
    """Add security headers to all responses — defense in depth against XSS and clickjacking."""
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        # No 'unsafe-inline' for scripts: the page script lives in
        # /static/app.js and binds its handlers with addEventListener, so an
        # injected on*= attribute or <script> block is refused by the browser.
        "script-src 'self'; "
        # Styles still need it (style= attributes); CSS cannot run script.
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none';"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


# C0 controls except tab and newline, DEL, and the C1 block (which includes
# \x9b, the single-byte CSI). Carriage returns are normalised to \n first.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _strip_control_chars(value: str) -> str:
    """Remove terminal control characters, keeping ordinary line structure.

    Only \x00 used to be removed, so ESC/BEL/BS reached the API response and,
    through the same stored rows, the CLI's terminal output.
    """
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    return _CONTROL_CHARS_RE.sub("", value)


def sanitize_cve(cve: dict) -> dict:
    """Sanitize CVE data before returning to frontend — removes control characters and truncates long strings."""
    safe = {}
    str_fields = ["id", "software", "description", "severity", "source", "url", "published_at", "cvss_version"]
    for field in str_fields:
        val = cve.get(field)
        if isinstance(val, str):
            val = _strip_control_chars(val).strip()
            # Truncate excessively long strings
            if field == "description" and len(val) > 2000:
                val = val[:2000] + "..."
            elif field not in ["description", "url"] and len(val) > 200:
                val = val[:200]
        safe[field] = val
    # Numeric fields. The EPSS pair is passed through as stored, including a
    # missing one: `.get` yields None, and None here means FIRST does not score
    # the CVE — which a 0.0 would misreport as "almost certainly not exploited".
    # Why the row is where it is, as the CLI prints it: a rank without its
    # reason is a number taken on trust.
    rank = priority(cve)
    safe["priority"] = rank.label
    safe["priority_reason"] = _strip_control_chars(rank.reason)[:300]
    for flag in ("known_exploited", "kev_ransomware"):
        safe[flag] = cve.get(flag) if isinstance(cve.get(flag), bool) else None
    for field in ("kev_date_added", "kev_due_date"):
        value = cve.get(field)
        safe[field] = _strip_control_chars(value).strip()[:20] if isinstance(value, str) else None
    for field in ("verdict", "verdict_reason", "verdict_fixed_version", "judged_version"):
        value = cve.get(field)
        safe[field] = _strip_control_chars(value).strip()[:300] if isinstance(value, str) else None
    safe["cvss_score"] = cve.get("cvss_score")
    safe["epss_score"] = cve.get("epss_score")
    safe["epss_percentile"] = cve.get("epss_percentile")
    return safe

@app.get("/api/watchlist")
async def api_watchlist():
    # `watchlist` keeps its shape for what already reads it; `entries` adds
    # what is installed (docs/DESIGN.md §5.1). One query for both: two made the
    # endpoint 24% slower (CodSpeed, #59).
    entries = await get_watch_entries()
    return {"watchlist": [e.name for e in entries],
            "entries": [{"name": e.name, "installed_version": e.installed_version, "cpe": e.cpe}
                        for e in entries]}

@app.post(
    "/api/watchlist/import",
    dependencies=[Depends(require_same_origin), Depends(require_api_key)],
    responses={
        400: {"description": "Invalid payload — expected a list of software names"},
        401: {"description": "Missing or invalid API key"},
        403: {"description": "Cross-site request refused"},
    },
)
async def api_watchlist_import(payload: dict):
    """Import a list of software names into the watchlist."""
    software_list = payload.get("software", [])
    if not isinstance(software_list, list):
        raise HTTPException(status_code=400, detail="Expected {'software': [...list of names...]}")
    added = []
    skipped = []
    rejected = []
    for raw in software_list:
        name = normalise_software_name(raw)
        if name is None:
            # Reported rather than dropped silently: an import file usually
            # contains some junk lines and the caller should see which.
            rejected.append(str(raw)[:SOFTWARE_NAME_MAX_LENGTH])
            continue
        if await add_to_watchlist(name):
            added.append(name)
        else:
            skipped.append(name)
    return {"added": added, "skipped": skipped, "rejected": rejected, "total": len(added)}

@app.post(
    "/api/watchlist/{software}",
    dependencies=[Depends(require_same_origin), Depends(require_api_key)],
    responses={401: {"description": "Missing or invalid API key"},
               403: {"description": "Cross-site request refused"}},
)
async def api_add(
    software: str = Path(
        ..., min_length=1, max_length=SOFTWARE_NAME_MAX_LENGTH, pattern=SOFTWARE_NAME_PATTERN
    ),
    version: str | None = Query(None, min_length=1, max_length=64),
    cpe: str | None = Query(None, min_length=1, max_length=256),
):
    # Normalise here too, so both routes store the same canonical value.
    name = normalise_software_name(software)
    if name is None:
        raise HTTPException(status_code=422, detail="Invalid software name")
    # The same checks as `patchradar add`, before anything is written.
    if version is not None and not orderable(version):
        raise HTTPException(status_code=422, detail=f"{version} is not a version the scan can compare")
    parsed = None
    if cpe is not None:
        try:
            parsed = parse_cpe(cpe)
        except CpeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    added = await add_to_watchlist(name)
    if version is not None or parsed is not None:
        await set_installed(name, version=version, cpe=parsed)
    entry = next(e for e in await get_watch_entries() if e.name == name)
    return {"added": added, "software": name,
            "installed_version": entry.installed_version, "cpe": entry.cpe}


@app.delete(
    "/api/watchlist/{software}",
    dependencies=[Depends(require_same_origin), Depends(require_api_key)],
    responses={401: {"description": "Missing or invalid API key"},
               403: {"description": "Cross-site request refused"}},
)
async def api_remove(software: str = Path(..., min_length=1, max_length=200)):
    # The canonical form the add routes store: " nginx " added "nginx", and
    # removing " nginx " looked for a name that was never there.
    name = software.strip().lower()
    removed = await remove_from_watchlist(name)
    return {"removed": removed, "software": name}

@app.get("/api/cves")
async def api_cves(software: str = Query(None, min_length=1, max_length=100), limit: int = Query(50, ge=1, le=200)):
    cves = await get_cves(software=software, limit=limit)
    sanitized = [sanitize_cve(c) for c in cves]
    return {"cves": sanitized, "total": len(sanitized)}

async def _scan_one(sw: str, days: int, errors: list[dict], entry: WatchEntry | None = None,
                    verdicts: dict | None = None) -> int:
    """Collect and persist every source for a single package.

    A source that fails is recorded in `errors` rather than silently counted
    as zero, and whatever it managed to return before failing is still saved.
    """
    from patchradar.db.database import save_cve
    # Debian and KEV are each served from a process-wide snapshot, so they cost
    # one download per scan rather than one per package.
    #
    # KEV ignores `days`: it is a standing list of what is being exploited, not
    # a feed of recent publications, and the entries that have been on it
    # longest are the ones that have gone unpatched the longest.
    #
    # VulDB only with its key, as in the CLI: without it `errors` always held its
    # refusal, so a scan could never come back without errors.
    fetches = [
        lambda: nvd_fetch(sw, days_back=days),
        lambda: msrc_fetch(sw, days_back=days),
        lambda: debian_fetch(sw),
        # By the entry's CPE as well as by name, as in the CLI (collectors/kev.py)
        lambda: kev_fetch(sw, cpe=entry.cpe) if entry is not None and entry.cpe else kev_fetch(sw),
    ]
    if vuldb_api_key():
        fetches.append(lambda: vuldb_fetch(sw, days_back=days))
    collected: list[dict] = []
    for fetch in fetches:
        try:
            cves = await fetch()
        except CollectorError as exc:
            logger.warning("scan of %r incomplete: %s", sw, exc)
            errors.append({"software": sw, "source": exc.source,
                           "reason": exc.reason, "status": exc.status})
            cves = exc.partial
        collected += cves
    # One row per CVE before anything counts or stores it, as `_scan_target` in
    # the CLI does: a CVE that NVD scores and CISA lists arrived once from each,
    # and was counted twice — so the two scans gave different totals for the
    # same machine, which is what keeping them in step was meant to prevent.
    collected = merge_by_cve(collected)
    # As in the CLI: what KEV or MSRC alone found is looked up in NVD by id,
    # for an entry that can be judged.
    installed = entry.installed() if entry is not None else None
    if installed is not None:
        collected, _, failure = await with_records_for_the_rest(collected, sw)
        if failure is not None:
            logger.warning("scan of %r: NVD could not be asked by id: %s", sw, failure)
            errors.append({"software": sw, "source": failure.source,
                           "reason": failure.reason, "status": failure.status})
        # And what NVD has not analysed is judged on the CNA's record, as in the CLI
        collected, _, failure = await with_cna_statements(collected)
        if failure is not None:
            logger.warning("scan of %r: CVE.org could not be asked: %s", sw, failure)
            errors.append({"software": sw, "source": failure.source,
                           "reason": failure.reason, "status": failure.status})
    # FIRST is asked once per package about everything the sources returned,
    # before any of it is stored, so the EPSS fields land in the same row as the
    # CVE rather than in a second pass over the database. It cannot change the
    # count: EPSS scores CVEs, it does not find them.
    try:
        await epss_enrich(collected)
    except CollectorError as exc:
        logger.warning("scan of %r unranked by EPSS: %s", sw, exc)
        errors.append({"software": sw, "source": exc.source,
                       "reason": exc.reason, "status": exc.status})
    # Judged by the function the CLI judges with, before anything is stored, so
    # the verdict lands with the link and the two scans give one answer.
    watched = parse_cpe(entry.cpe) if entry is not None and entry.cpe and installed is not None else None
    mark(collected, installed, watched)
    if installed is not None and verdicts is not None:
        found = [cve["verdict"] for cve in collected]
        verdicts[sw] = {status: found.count(status) for status in (AFFECTED, NOT_EVALUABLE, NOT_AFFECTED)}
    for cve in collected:
        await save_cve(cve)
    return len(collected)


@app.post(
    "/api/scan",
    dependencies=[Depends(require_same_origin), Depends(require_api_key)],
    responses={401: {"description": "Missing or invalid API key"},
               403: {"description": "Cross-site request refused"}},
)
async def api_scan(days: int = Query(7, ge=1, le=90)):
    watchlist = await get_watchlist()
    entries = {entry.name: entry for entry in await get_watch_entries()}
    verdicts: dict[str, dict[str, int]] = {}
    total = 0
    results = {}
    errors: list[dict] = []
    timed_out = False
    try:
        # A whole-scan deadline: upstream feeds are slow and unbounded, and a
        # scan that never returns pins a worker indefinitely.
        async with asyncio.timeout(SCAN_TIMEOUT_SECONDS):
            for sw in watchlist:
                count = await _scan_one(sw, days, errors, entries.get(sw), verdicts)
                results[sw] = count
                total += count
    except TimeoutError:
        # Partial results are already persisted; report the truncation instead
        # of letting an incomplete scan look like a clean bill of health.
        timed_out = True
        logger.warning(
            "scan exceeded %ss budget after %d/%d packages",
            SCAN_TIMEOUT_SECONDS, len(results), len(watchlist),
        )
    return {
        "total": total,
        "by_software": results,
        # Per product judged against its installed version: how many of the
        # CVEs found by name affect it, could not be evaluated, do not affect it.
        "verdicts": verdicts,
        "timed_out": timed_out,
        "scanned": len(results),
        "watched": len(watchlist),
        # Non-empty means a source could not be queried: either a count above is
        # a lower bound rather than an answer, or — when the source is FIRST
        # EPSS, which scores CVEs instead of finding them — the counts hold and
        # the stored rows carry no exploitation forecast.
        "errors": errors,
    }

@app.get("/api/stats")
async def api_stats():
    from patchradar.db.database import DB_PATH
    async with aiosqlite.connect(DB_PATH) as db:
        async with db.execute("SELECT COUNT(*) FROM cves") as cur:
            total = (await cur.fetchone())[0]
        async with db.execute(
            "SELECT severity, COUNT(*) FROM cves GROUP BY severity"
        ) as cur:
            by_severity = dict(await cur.fetchall())
        # Per product through the links: a CVE that concerns two products is
        # one CVE in `total` and one in each of their counts.
        async with db.execute("""
            SELECT software, COUNT(*) FROM (
                SELECT id AS cve_id, software FROM cves
                UNION SELECT cve_id, software FROM cve_software
                WHERE cve_id IN (SELECT id FROM cves)
            ) GROUP BY software ORDER BY COUNT(*) DESC
        """) as cur:
            by_software = dict(await cur.fetchall())
    watchlist = await get_watchlist()
    return {
        "total_cves": total,
        "watched": len(watchlist),
        "by_severity": by_severity,
        "by_software": by_software,
    }


@app.get("/api/cves/{cve_id}", responses={404: {"description": "CVE not found"}})
async def api_cve_detail(cve_id: str = Path(..., min_length=1, max_length=50)):
    """Get a single CVE by ID."""
    from patchradar.db.database import DB_PATH
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM cves WHERE id = ?", (cve_id,)
        ) as cursor:
            row = await cursor.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="CVE not found")
    return sanitize_cve(dict(row))

@app.get(
    "/health",
    responses={503: {"description": "A dependency is unhealthy"}},
)
async def health():
    """Liveness/readiness probe for Docker and orchestrators.

    Deliberately unauthenticated: a healthcheck should not need a credential.
    It touches the database, so an unwritable volume reports unhealthy rather
    than passing on a process that cannot serve a single real request.
    """
    from patchradar.db.database import DB_PATH
    db_status = "ok"
    try:
        async with aiosqlite.connect(DB_PATH) as db:
            await db.execute("SELECT 1")
    except Exception:
        db_status = "error"
    body = {
        "status": "ok" if db_status == "ok" else "degraded",
        "version": pkg_version("patchradar"),
        "database": db_status,
    }
    return JSONResponse(content=body, status_code=200 if db_status == "ok" else 503)


@app.get("/", response_class=HTMLResponse)
async def index():
    html_path = FilePath(__file__).parent / "templates" / "index.html"
    html = html_path.read_text(encoding='utf-8')
    html = html.replace('__VERSION__', pkg_version('patchradar'))
    return HTMLResponse(content=html)
