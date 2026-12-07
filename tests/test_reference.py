import json
import tempfile
from pathlib import Path
from zipfile import ZipFile

from auditor.config import FIXTURES, Paths, write_json
from auditor.jobs import new_id, scan
from auditor.reference import in_range, index_osv


def test_osv_known_fix_requires_a_fixed_event_in_the_matching_range():
    def events(ending):
        return [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, ending]}]

    assert in_range("1.2.0", events({"fixed": "2.0.0"}), "PyPI", fixes_only=True)
    assert in_range("1.2.0", events({"limit": "2.0.0"}), "PyPI")
    assert not in_range("1.2.0", events({"limit": "2.0.0"}), "PyPI", fixes_only=True)
    assert not in_range("2.1.0", events({"fixed": "2.0.0"}), "PyPI", fixes_only=True)


def test_offline_advisory_index_matches_pinned_versions():
    with tempfile.TemporaryDirectory(prefix="osv-test-", dir=FIXTURES) as temporary:
        work = Path(temporary)
        root = work / "input"
        root.mkdir()
        (root / "requirements.txt").write_text("auditor-fixture==1.2.0\nunknown-package>=10\n")
        paths = Paths(work / "state", work / "Output", work / "config", work / "reference")
        paths.reference.mkdir()
        archive = work / "synthetic-osv.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("SYNTHETIC-OSV-1.json", json.dumps({
                "id": "SYNTHETIC-OSV-1",
                "affected": [{"package": {"ecosystem": "PyPI", "name": "Auditor_Fixture"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [
                                  {"introduced": "1.0.0"}, {"fixed": "1.3.0"},
                              ]}]}],
            }))
        assert index_osv(archive, paths.reference / "synthetic.sqlite", "PyPI") == 1
        write_json(paths.reference / "PyPI.json", {"artifact": "synthetic.sqlite", "sha256": "fixture",
                                                   "installed": "2026-12-04T00:00:00-05:00"})
        job = scan(paths, root, new_id(), 1, offline=True)
        findings = [item for item in job["findings"] if item["rule"] == "osv-dependency"]
        assert len(findings) == 1
        assert "SYNTHETIC-OSV-1" in findings[0]["rationale"]
        assert findings[0]["verdict"] == "real" and findings[0]["column"] == "auditor-fixture@1.2.0"
        assert job["coverage"][0]["status"] == "partial"


def test_dpkg_version_ordering():
    from auditor.reference import dpkg_compare

    assert dpkg_compare("1.0-1", "1.0-2") < 0
    assert dpkg_compare("1:0.9", "2.0") > 0
    assert dpkg_compare("1.0~rc1", "1.0") < 0
    assert dpkg_compare("3.0.11-1~deb12u2", "3.0.11-1~deb12u3") < 0
    assert dpkg_compare("2.36-9+deb12u4", "2.36-9+deb12u4") == 0


def test_installed_debian_packages_match_offline_osv_for_the_release():
    with tempfile.TemporaryDirectory(prefix="osv-deb-", dir=FIXTURES) as temporary:
        work = Path(temporary)
        root = work / "input" / "server"
        (root / "var/lib/dpkg").mkdir(parents=True)
        (root / "etc").mkdir()
        (root / "etc/os-release").write_text('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
        (root / "var/lib/dpkg/status").write_text(
            "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n\n"
            "Package: bash\nStatus: install ok installed\nVersion: 5.2.15-2+b2\n\n"
            "Package: removed\nStatus: deinstall ok config-files\nVersion: 1.0\n")
        paths = Paths(work / "state", work / "Output", work / "config", work / "reference")
        paths.reference.mkdir()
        archive = work / "debian.zip"
        with ZipFile(archive, "w") as bundle:
            for identity, release, fixed in (("DSA-0001-1", "Debian:12", "3.0.11-1~deb12u3"),
                                             ("DSA-0002-1", "Debian:11", "9.9")):
                bundle.writestr(f"{identity}.json", json.dumps({"id": identity, "affected": [{
                    "package": {"ecosystem": release, "name": "openssl"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}))
        assert index_osv(archive, paths.reference / "debian.sqlite", "Debian") == 2
        write_json(paths.reference / "Debian.json", {"artifact": "debian.sqlite", "sha256": "fixture",
                                                     "installed": "2026-12-04T00:00:00-05:00"})
        job = scan(paths, work / "input", new_id(), 1, offline=True)
        findings = [item for item in job["findings"] if item["rule"] == "osv-dependency"]
        assert [item["column"] for item in findings] == ["openssl@3.0.11-1~deb12u2"]
        assert "DSA-0001-1" in findings[0]["rationale"] and "DSA-0002-1" not in findings[0]["rationale"]
