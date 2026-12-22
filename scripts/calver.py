#!/usr/bin/env python3
"""What a PatchRadar version looks like: the one rule, for scripts, tests and workflows.

`YEAR.N`, and `YEAR.N.y` for a fix on top of a release already out. N and y are
counters that start at one: N is neither a week nor a month, and does not have two
digits by right. A leading zero is refused, and so is a fix numbered zero, because
PEP 440 drops both: 2027.01 is 2027.1 and 2027.3.0 is 2027.3, so the git tag would
name one version and PyPI another.

docker.yml, publish.yml and sbom.yml spell `RELEASE_TAG` out instead of reading it
from here: docker.yml checks out the tag it rebuilds, and an older one does not have
this file. `tests/test_version_rule.py` holds the copies to this one and runs the
workflows' own steps on the same table of valid and refused versions.
"""

from __future__ import annotations

import re

RELEASE_TAG = r"^[0-9]{4}\.[1-9][0-9]*(\.[1-9][0-9]*)?$"


def is_release(version: str) -> bool:
    """Whether `version`, written without a v, is one PatchRadar can publish."""
    return re.fullmatch(RELEASE_TAG, version) is not None
