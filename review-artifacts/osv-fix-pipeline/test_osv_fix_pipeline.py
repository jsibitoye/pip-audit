"""Replay one captured advisory through collection, resolution, and file fixing."""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path

import pytest
import requests

SOURCE = Path(os.environ["PIP_AUDIT_REVIEW_SOURCE"]).resolve()
sys.path.insert(0, str(SOURCE))

import pip_audit  # noqa: E402
from pip_audit._dependency_source.requirement import RequirementSource  # noqa: E402
from pip_audit._fix import ResolvedFixVersion, resolve_fix_versions  # noqa: E402
from pip_audit._service import OsvService  # noqa: E402

assert Path(pip_audit.__file__).resolve().is_relative_to(SOURCE)
ADVISORY = json.loads(
    Path(__file__).with_name("GHSA-7xgj-8392-5q4r.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("package", ["fastmcp", "fastmcp-slim"])
@pytest.mark.parametrize("original,expected", [("3.4.9", "3.4.10"), ("4.1.1", "4.1.2")])
@pytest.mark.parametrize("reverse_affected", [False, True])
def test_osv_fix_pipeline(
    package, original, expected, reverse_affected, monkeypatch, tmp_path
):
    advisory = copy.deepcopy(ADVISORY)
    if reverse_affected:
        advisory["affected"].reverse()

    # The captured advisory explicitly enumerates affected releases. Only this
    # advisory is replayed: this is not a live audit of every current advisory.
    affected_versions = {
        version
        for entry in advisory["affected"]
        if entry["package"]
        == {
            "name": package,
            "ecosystem": "PyPI",
            "purl": f"pkg:pypi/{package}",
        }
        for version in entry["versions"]
    }
    assert original in affected_versions
    assert expected not in affected_versions

    queries = []

    def reject_network(*args, **kwargs):
        raise AssertionError("Unexpected live network request")

    def replay_query(url, *, data, timeout):
        assert url == OsvService.DEFAULT_OSV_URL
        query = json.loads(data)
        assert query["package"] == {"name": package, "ecosystem": "PyPI"}
        queries.append(query["version"])
        payload = {"vulns": [advisory]} if query["version"] in affected_versions else {}
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps(payload).encode("utf-8")
        return response

    monkeypatch.setattr(requests.Session, "request", reject_network)
    service = OsvService(cache_dir=tmp_path / "cache")
    monkeypatch.setattr(service.session, "post", replay_query)

    requirements = tmp_path / "requirements.txt"
    requirements.write_text(f"{package}=={original}\n", encoding="utf-8")
    source = RequirementSource([requirements], no_deps=True, disable_pip=True)
    results = dict(service.query_all(source.collect()))
    fixes = list(resolve_fix_versions(service, results))
    assert len(fixes) == 1
    fix = fixes[0]
    if isinstance(fix, ResolvedFixVersion):
        source.fix(fix)

    actual = requirements.read_text(encoding="utf-8")
    assert actual == f"{package}=={expected}\n", (
        f"queries={queries}, fix={fix}, requirements={actual!r}"
    )
    assert queries == [original, expected]
    assert isinstance(fix, ResolvedFixVersion)
    assert fix.version > fix.dep.version
