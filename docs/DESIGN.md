# PatchRadar — design

Written on 2026-10-17. `affected.py`, `inventory.py` and the tests around them
referred to "the versionradar design, §5" for the watchlist columns a
version-aware scan needs; that text was never committed and could not be found.
This document is the design the code refers to, reconstructed from what those
modules already commit to — the column names in `inventory.py`, the rules in
`affected.py`, the boundary in `tests/test_priority_wiring.py` — so that every
reference to §5 now points at something that exists. Sections 1 to 4 describe
what PatchRadar already does; §5 is what the version-aware scan adds.

## 1. The question

"Which published vulnerabilities concern the software I run, and which first?"
A scan answers it for each entry of the watchlist, on demand: there is no
scheduler and no notification inside PatchRadar.

## 2. Sources

NVD, MSRC and CISA KEV answer every scan; VulDB only with `VULDB_API_KEY`; the
Debian Security Tracker on a scan started from the web UI. FIRST EPSS finds
nothing on its own: it scores the CVEs the sources returned. Nor does CVE.org:
for an entry that can be judged, it is asked for the CNA's record of each CVE
NVD has not analysed yet (§5.3). A source that
fails makes the scan *incomplete*, and only a scan every queried source answered
may say "no CVEs found".

## 3. Matching by name

Each source is asked by keyword, and a record is kept when the keyword names
the software as a word (`names.keyword_pattern`); MSRC also through the products
an entry lists as Known Affected. This finds the CVEs that **name** the software.
It cannot say whether they affect the version installed: a CVE fixed in 8.9.6.4
and a CVE that only ever affected 7.3.3 look the same. §5 is the answer to that.

## 4. Ranking

CISA KEV (exploited now) before FIRST EPSS (likely in 30 days, threshold 10%)
before CVSS, which only breaks ties. `priority.py` holds the order and the
reason printed beside each rank.

## 5. The installed version

### 5.1 Watchlist columns

Five columns on `watchlist`, every one nullable and without a default — a
missing version is an absence, and a default would be a claim:

| column | holds | set by |
|---|---|---|
| `cpe` | the CPE 2.3 name of the product, as NVD writes it: `cpe:2.3:a:notepad-plus-plus:notepad\+\+` | `add --cpe` |
| `vendor` | the vendor source that answers by version — `inventory.py`'s *source*: `chrome`, `edge`, `msrc`, `mozilla` | the inventory import, once confirmed (§5.6) |
| `product_id` | the product that source needs: `chrome`, `Edge` | the inventory import, once confirmed |
| `installed_version` | the version installed, `8.5.0` | `add --version` |
| `channel` | the release channel the source answers for (stable, ESR, LTS) | the inventory import, once confirmed |

An existing database gets them on the next start, as `cves` got its EPSS columns.

Two routes to an answer by version, kept apart: the CPE, through NVD's
configurations, which the scan judges with today; and a vendor source, which
`inventory.py` proposes and a person confirms. The CPE's own vendor and product
(`notepad-plus-plus`, `notepad\+\+`) are read from `cpe` when the scan needs
them, not stored. Until 2026-10-17 they were stored in `vendor` and `product_id`,
by a misreading of this table that `inventory.py` contradicted; no release
carried that.

### 5.2 Nothing is guessed

The CPE is typed by a person, never derived from the name. Measured on a real
inventory, a name-to-CPE guess mapped `MX5` to a Juniper router and
`Visual C++ 2012` to `visual_c++:2008`, and nothing in the output said so
(`inventory.py`). `add` checks the form only: `cpe:2.3:`, a part, a vendor and a
product, neither `*` nor `-`. A product written with a CPE special character
unescaped — `notepad++` instead of `notepad\+\+` — is refused with the escaped
form shown, because NVD would match nothing and the scan would read as clean.

CPE 2.3 names match without regard to case, and NVD writes them in lower case:
the CPE is stored in lower case, and the verdict compares vendor and product
without regard to case. Compared as typed, `cpe:2.3:a:Mozilla:Thunderbird`
matched nothing and made every CVE "not affected".

The version must be one `affected.py` can order. One it cannot read is refused
at `add`, not discovered as "not evaluable" on every CVE of every scan.

### 5.3 Three verdicts per CVE

For an entry with both `installed_version` and `cpe`, each CVE the scan finds by
name is judged against the installed version with NVD's own `configurations`:

- **affected** — a vulnerable `cpeMatch` for the vendor and product contains the
  version. "Fixed in X" only where NVD states `versionEndExcluding: X`.
- **not affected** — NVD lists the affected products and versions, and this
  version of this product is not among them.
- **not evaluable** — anything that cannot be decided: NVD has not yet stated
  which products the CVE affects (no `configurations`, the usual state of a CVE
  for weeks after publication) and the CNA's record does not decide it either
  (below), NVD could not be asked about a CVE that came
  from KEV or MSRC alone, or NVD's versions belong to another scheme than the
  installed one (`2.07` against `16.0.14334`). Also a CVE whose range contains
  the version only under a condition the watchlist cannot confirm, which the
  reason names: an AND configuration with another product, mostly the
  operating system (Chrome *on Android*), or an update or edition the watched
  CPE does not name (`7-zip:4.43:beta`, Firefox `sw_edition: esr` beside `-`).
  A CPE that names it (`cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*`) is judged
  on that edition's ranges only. A `-` in a field counts as a condition only
  when the record names the product with another value there too.

A CVE that reached the scan only through KEV or MSRC, which carry no
`cpeMatch`, is looked up in NVD by id (`cveId=`) for an entry that can be judged,
and NVD's record is merged in — configurations and score with it. Paced like
every request to NVD; an entry matched by name costs no lookup.

A CVE NVD has not analysed yet (`configurations` empty) is judged on the record
of the CNA that published it, often the vendor itself, which CVE.org serves as
CVE JSON 5 (`https://cveawg.mitre.org/api/cve/<id>`; one request per CVE, paced
as a keyless client is at NVD, nothing but the id in the path). Once NVD has
analysed the CVE, NVD's verdict stands. The CNA's record is less regular than
NVD's, so it is read cautiously (`affected.judge_cna`):

- an `affected` entry is the watched product's when its `cpes` (2.3 or 2.2
  form) name the same vendor and product — and, when they name a version, one
  that takes in the installed one: `enterprise_linux:9` for 9.4 — or, without
  `cpes`, when its vendor and its product less the vendor's words are the CPE's:
  "Apache Tomcat" is `tomcat`, "Apache Tomcat Native" is not;
- **affected** when an `affected` range contains the version; "fixed in X" only
  with `lessThan: X`, as only `versionEndExcluding` gives one at NVD;
- **not affected** only when the vendor says so for that version: an
  `unaffected` range contains it, or no range does under
  `defaultStatus: unaffected`;
- **not evaluable** otherwise: no entry names the product (never an
  absolution), `unknown` covers the version, the versions are git commits or of
  another scheme, there is no `defaultStatus` (CVE JSON 5 reads that as
  unknown), or the watched CPE names an update or edition, which the record has
  no field for.

A pre-release bound (`9.0.0.M1`, `10.1.0-M1`) stands for its release when the
installed version is a release: a release is at or after X-M1 exactly when it
is at or after X, and before X-M1 exactly when it is before X. An installed
pre-release is not a version the ranges are compared with.

A bound that ends in `*` is a whole branch, as the CVE JSON 5 schema defines
it ("an arbitrarily large number in the version ordering"): `115.45` up to
`115.*` is every 115.x from 115.45 on, with `lessThan` and `lessThanOrEqual`
alike, and a version is past it only when its leading numbers are past `115`.
Mozilla's CNA writes one such span per branch, and the Linux CNA writes
`5.10.*`. The current branch starts at a bare major, `160`: a bare number is
a major version of the same scheme when it is as wide as the first component
of the other side, so `160` orders against `161.0.1` and `2010` does not
against `16.0.14334.20906`.

"Not evaluable" never becomes "not affected": for a security tool an answer it
cannot give is not an absolution.

### 5.4 What the scan prints

- The table lists the CVEs that are **affected** or **not evaluable**, each with
  its verdict. The **not affected** ones are counted, not listed; `scan --all`
  lists them too, with their verdict.
- One line per entry says the split: found by name, how many affect the
  installed version, how many could not be evaluated, how many do not affect it.
- When NVD states fixes: which version closes how many of the affected ones, and
  that the rest stay open because NVD does not say where they were fixed — not
  because the update falls short (`affected.summarise`).
- Always, for a versioned entry: the caveat that a count from NVD is a count of
  identifiers requested, not of flaws (`affected.CAVEAT`).
- An entry without a version is scanned by name as before, and the scan says
  once which entries were matched by name only.

The total line keeps its meaning: CVEs found by name.

### 5.5 What is stored

The verdict is kept on the link between a CVE and a product, `cve_software`
(`verdict`, `verdict_reason`, `verdict_fixed_version`, `judged_version`), because
one CVE stored once can be affected for one watched product and not for another.
The latest scan decides it. It is read back only while the installed version is
still `judged_version`: after `add --version` with a new version, the old verdict
is not shown until a scan judges the new one. `status` and `/api/cves` show it;
the API records version and CPE (`POST /api/watchlist/{name}?version=&cpe=`) and
judges with the same function as the CLI (`affected.mark`).

What decides a rank is stored too: `known_exploited`, `kev_ransomware`,
`kev_date_added`, `kev_due_date` and the provider's `cvss_exploit_maturity`, in
`cves`, refreshed by every scan that brings them (CISA lists a CVE long after NVD
publishes it). `status` and `/api/cves` list most urgent first, with the order
`priority.sql_order` builds from the rules a scan ranks by, and an index on that
expression keeps a listing of 50 a read of 50 rows.

### 5.6 Order of work

1. **PR-01a** — the columns, `add --version --cpe`, the verdict for NVD records
   in the command-line scan, `--all`, the README.
2. **PR-01b** — in three parts: the verdict stored and the API (01b-1); KEV
   and MSRC entries judged through NVD's record of the same CVE (01b-2); the KEV
   fields stored, with the database-backed listings ranked by priority (01b-3).
3. **PR-01c** — `patchradar import --accept "<name>"` writing the products a
   person confirmed, only those the survey identified completely (source and
   product), into `vendor`, `product_id` and `installed_version` (01c-1);
   the web UI (01c-2). `channel` stays empty until a source the survey
   identifies needs one: the two certain today, Chrome and Edge, are matched
   without it.

## 6. What PatchRadar does not do

It does not read the machine it runs on: the inventory collector is a separate
script whose output is read elsewhere. It does not install, update or patch
anything, and a CVE count from any source is not a statement that the software
is safe.
