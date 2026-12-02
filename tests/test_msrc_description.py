"""
PatchRadar — an MSRC entry is described by its Description note, not its title (#149).

`_extract_description` looked for the note of Type 1. In MSRC's CVRF documents
the note titled "Description" is Type 2 (FAQ is 4, Customer Action Required 6,
the tag 7, the CNA 8), and none of the recorded entries has a Type 1 note: every
MSRC entry was described by its title, "Windows Kernel Information Disclosure
Vulnerability", in place of what MSRC wrote about it. The value is HTML; NVD's
descriptions are plain text and the CLI prints them in a table, so it is reduced
to text.

The fixtures are the recorded October 2026 document and the September excerpt.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from patchradar.collectors import msrc

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def _entries(name: str) -> dict[str, dict]:
    document = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return {vuln["CVE"]: vuln for vuln in document["Vulnerability"]}


OCTOBER = _entries("msrc_2026_oct_excerpt_recorded.json")
SEPTEMBER = _entries("msrc_2026_sep_excerpt.json")


def test_the_recorded_description_note_is_type_2():
    """What the fix rests on, pinned to the recording: no entry has a Type 1 note."""
    for vuln in (*OCTOBER.values(), *SEPTEMBER.values()):
        types = {note["Type"]: note.get("Title") for note in vuln["Notes"]}
        assert types.get(2) == "Description", vuln["CVE"]
        assert 1 not in types, vuln["CVE"]


def test_an_entry_is_described_by_what_msrc_wrote():
    parsed = msrc._parse_vuln(OCTOBER["CVE-2026-102187"], "windows kernel")

    assert parsed is not None
    assert parsed["description"] == (
        "Use of uninitialized resource in Windows Kernel allows an authorized attacker "
        "to disclose information locally."
    )


@pytest.mark.parametrize("cve", sorted(SEPTEMBER))
def test_every_recorded_entry_has_its_description_as_text(cve):
    """Entries MSRC lists for another vendor's CVE (OpenLDAP, the Linux kernel)
    have an empty Description: those keep their title, as before."""
    vuln = SEPTEMBER[cve]
    written = next(note.get("Value") or "" for note in vuln["Notes"] if note["Type"] == 2)
    description = msrc._extract_description(vuln)

    if not written.strip():
        assert description == ""
        return
    assert description
    assert description != msrc._title(vuln)
    assert "<" not in description and ">" not in description
    assert description == description.strip()


def test_html_is_reduced_to_text():
    value = "<p>Use after free in A&amp;B allows\n an attacker &lt;x&gt;.</p>\n<p>Two.</p>"
    vuln = {"Notes": [{"Type": 2, "Value": value}]}

    assert msrc._extract_description(vuln) == "Use after free in A&B allows an attacker <x>. Two."


@pytest.mark.parametrize("notes", [
    [],
    [{"Type": 4, "Value": "<p>FAQ</p>"}],
    [{"Type": 2}],
    [{"Type": 2, "Value": None}],
    [{"Type": 2, "Value": "<p></p>"}],
])
def test_without_a_description_the_title_stands_in(notes):
    vuln = {"CVE": "CVE-2026-1", "Title": {"Value": "Windows Thing Vulnerability"}, "Notes": notes,
            "RevisionHistory": []}

    assert msrc._extract_description(vuln) == ""
    assert msrc._parse_vuln(vuln, "windows thing")["description"] == "Windows Thing Vulnerability"
