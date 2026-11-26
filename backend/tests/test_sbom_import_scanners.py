"""An imported SBOM matched by the scanner sidecar (Trivy / Grype) instead of the local DB.

The local DB has no distro advisories, so it misses OS packages whose binary name
differs from the product name (libssl3, libc6) and cannot see backported fixes.
With scanners the import runs through the image-scan pipeline, as type "sbom".
"""
from __future__ import annotations

from typing import Any

import pytest

from app.core.config import settings
from app.schemas.scan import ImportSbomRequest, normalize_sbom_import_scanners
from app.services.scan_service import ScanService

DEB_PURL = "pkg:deb/debian/libssl3@3.0.16-1~deb12u1?distro=debian-12&upstream=openssl"


def _cyclonedx(name: str = "app") -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "container", "name": name}},
        "components": [
            {"bom-ref": "os", "type": "operating-system", "name": "debian", "version": "12"},
            {"bom-ref": "pkg-1", "type": "library", "name": "libssl3", "version": "3.0.16-1~deb12u1", "purl": DEB_PURL},
        ],
    }


# --------------------------------------------------------------------------
# Scanner list
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (None, []),
        ("", []),
        ([], []),
        ("grype", ["grype"]),
        (" trivy , grype ,", ["trivy", "grype"]),
        (["grype", "trivy", "grype"], ["grype", "trivy"]),
    ],
)
def test_sbom_import_scanners_are_normalized(given: Any, expected: list[str]) -> None:
    assert normalize_sbom_import_scanners(given) == expected


@pytest.mark.parametrize("given", [["syft"], "trivy,hecate", ["semgrep"]])
def test_only_trivy_and_grype_can_match_an_sbom(given: Any) -> None:
    with pytest.raises(ValueError, match="not supported for an SBOM import"):
        normalize_sbom_import_scanners(given)


def test_the_request_keeps_none_apart_from_an_empty_list() -> None:
    assert ImportSbomRequest(sbom={}).scanners is None
    assert ImportSbomRequest(sbom={}, scanners=[]).scanners == []


# --------------------------------------------------------------------------
# import_sbom: which path
# --------------------------------------------------------------------------

class _Targets:
    def __init__(self) -> None:
        self.upserted: list[Any] = []
        self.running: list[tuple[Any, ...]] = []

    async def get(self, _target_id: str) -> None:
        return None

    async def upsert(self, doc: Any) -> None:
        self.upserted.append(doc)

    async def update_running_state(self, *args: Any) -> None:
        self.running.append(args)


class _Scans:
    def __init__(self) -> None:
        self.inserted: list[Any] = []

    async def insert(self, doc: Any) -> str:
        self.inserted.append(doc)
        return "scan-1"


class _Stop(Exception):
    """Raised by a stub where the test has seen enough."""


@pytest.fixture
def importer(monkeypatch: pytest.MonkeyPatch) -> tuple[ScanService, _Targets, _Scans, list[dict[str, Any]]]:
    targets, scans = _Targets(), _Scans()
    service = ScanService(
        target_repo=targets, scan_repo=scans, finding_repo=None, sbom_repo=None, layer_repo=None, audit_service=None
    )
    started: list[dict[str, Any]] = []

    async def fake_background(**kwargs: Any) -> None:
        started.append(kwargs)

    async def no_local_match(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("the local DB must not be used when scanners are chosen")

    monkeypatch.setattr(service, "_run_scan_background", fake_background)
    monkeypatch.setattr(service, "_match_vulnerabilities_for_components", no_local_match)
    monkeypatch.setattr(settings, "sca_sbom_import_scanners", "")
    return service, targets, scans, started


async def test_an_import_with_scanners_starts_an_sbom_scan(importer: Any) -> None:
    service, targets, scans, started = importer
    sbom = _cyclonedx("web")
    result = await service.import_sbom(sbom_data=sbom, target_name="web", scanners=["grype", "trivy"])
    # The background task needs one loop turn to start.
    import asyncio

    await asyncio.sleep(0)

    assert result["status"] == "pending"
    assert result["scan_id"] == "scan-1"
    assert result["target_id"] == "sbom-import-web"
    assert targets.upserted[0].scanners == ["grype", "trivy"]
    assert targets.upserted[0].type == "sbom-import"
    scan = scans.inserted[0]
    assert (scan.status, scan.source, scan.scanners) == ("pending", "sbom-import", ["grype", "trivy"])
    assert targets.running == [("sbom-import-web", True, "scan-1", "pending")]
    assert len(started) == 1
    call = started[0]
    assert call["target_type"] == "sbom"
    assert call["sbom_document"] is sbom
    assert call["sbom_format"] == "cyclonedx-json"
    assert call["scanners"] == ["grype", "trivy"]


async def test_the_setting_is_the_default(importer: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    service, _targets, _scans, started = importer
    monkeypatch.setattr(settings, "sca_sbom_import_scanners", "grype")
    result = await service.import_sbom(sbom_data=_cyclonedx())
    import asyncio

    await asyncio.sleep(0)
    assert result["status"] == "pending"
    assert started[0]["scanners"] == ["grype"]


async def test_an_empty_list_keeps_the_local_db(importer: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    service, _targets, scans, started = importer
    monkeypatch.setattr(settings, "sca_sbom_import_scanners", "grype")

    async def stop(doc: Any) -> str:
        assert doc.status == "completed"  # the synchronous local-DB path
        raise _Stop

    monkeypatch.setattr(scans, "insert", stop)
    with pytest.raises(_Stop):
        await service.import_sbom(sbom_data=_cyclonedx(), scanners=[])
    assert started == []


async def test_a_check_with_scanners_creates_no_target(importer: Any) -> None:
    service, targets, scans, started = importer
    result = await service.import_sbom(sbom_data=_cyclonedx(), check=True, scanners=["grype"])
    import asyncio

    await asyncio.sleep(0)
    assert targets.upserted == []
    assert result["check"] is True
    assert scans.inserted[0].check is True
    assert scans.inserted[0].expires_at is not None
    assert started[0]["target_id"] == result["target_id"] != "sbom-import-app"


async def test_an_unknown_scanner_is_refused_before_anything_is_written(importer: Any) -> None:
    service, targets, scans, _started = importer
    with pytest.raises(ValueError, match="not supported"):
        await service.import_sbom(sbom_data=_cyclonedx(), scanners=["syft"])
    assert targets.upserted == [] and scans.inserted == []


# --------------------------------------------------------------------------
# The pipeline for type "sbom"
# --------------------------------------------------------------------------

class _Rows:
    def __init__(self) -> None:
        self.rows: list[Any] = []

    async def bulk_insert(self, docs: list[Any]) -> None:
        self.rows.extend(docs)


class _ScanStatus:
    async def update_status(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def update_fields(self, *_args: Any, **_kwargs: Any) -> None:
        return None


GRYPE_REPORT = {
    "matches": [
        {
            "vulnerability": {"id": "CVE-2026-31789", "severity": "High", "fix": {"versions": ["3.0.19-1~deb12u2"], "state": "fixed"}},
            "artifact": {"name": "libssl3", "version": "3.0.16-1~deb12u1", "type": "deb", "purl": DEB_PURL},
        }
    ]
}
TRIVY_REPORT = {
    "Results": [
        {
            "Target": "sbom.json (debian 12)",
            "Class": "os-pkgs",
            "Type": "debian",
            "Packages": [{"Name": "libssl3", "Version": "3.0.16-1~deb12u1", "Identifier": {"PURL": DEB_PURL}}],
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2026-31789",
                    "PkgName": "libssl3",
                    "InstalledVersion": "3.0.16-1~deb12u1",
                    "FixedVersion": "3.0.19-1~deb12u2",
                    "Severity": "HIGH",
                    "PkgIdentifier": {"PURL": DEB_PURL},
                }
            ],
        }
    ]
}


async def test_the_sbom_pipeline_sends_the_document_and_keeps_its_components(monkeypatch: pytest.MonkeyPatch) -> None:
    findings, sbom_rows = _Rows(), _Rows()
    service = ScanService(
        target_repo=None, scan_repo=_ScanStatus(), finding_repo=findings, sbom_repo=sbom_rows,
        layer_repo=None, audit_service=None,
    )
    calls: list[dict[str, Any]] = []

    async def fake_sidecar(**kwargs: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        calls.append(kwargs)
        scanner = kwargs["scanners"][0]
        report = GRYPE_REPORT if scanner == "grype" else TRIVY_REPORT
        return [{"scanner": scanner, "format": f"{scanner}-json", "report": report}], {}

    async def stop(*_args: Any, **_kwargs: Any) -> None:
        raise _Stop  # every scanner result is stored by now

    monkeypatch.setattr(service, "_call_scanner_sidecar", fake_sidecar)
    monkeypatch.setattr(service, "_add_bundled_libraries", stop)

    sbom = _cyclonedx()
    from datetime import UTC, datetime

    with pytest.raises(_Stop):
        await service._run_scan_background_inner(
            "scan-1", "app", "sbom-import-app", "sbom", ["grype", "trivy"], "sbom-import",
            datetime.now(tz=UTC), sbom_document=sbom, sbom_format="cyclonedx-json",
        )

    assert sorted(c["scanners"][0] for c in calls) == ["grype", "trivy"]
    assert all(c["target_type"] == "sbom" and c["sbom_document"] is sbom for c in calls)
    # SBOM rows: the document's packages only, not Trivy's package list again.
    assert [(r.name, r.version) for r in sbom_rows.rows if r.name == "libssl3"] == [("libssl3", "3.0.16-1~deb12u1")]
    # Findings: one per scanner, as for an image scan (merged at display time).
    assert sorted((f.scanner, f.vulnerability_id, f.package_name) for f in findings.rows) == [
        ("grype", "CVE-2026-31789", "libssl3"),
        ("trivy", "CVE-2026-31789", "libssl3"),
    ]


async def test_the_sidecar_payload_carries_the_document(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict[str, Any]] = []

    class _Response:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {"results": [], "metadata": None}

    class _Client:
        async def __aenter__(self) -> _Client:
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            return None

        async def post(self, _url: str, json: dict[str, Any]) -> _Response:
            sent.append(json)
            return _Response()

    from app.services import scan_service as module

    monkeypatch.setattr(module, "scanner_client", lambda timeout: _Client())
    service = ScanService(
        target_repo=None, scan_repo=None, finding_repo=None, sbom_repo=None, layer_repo=None, audit_service=None
    )
    sbom = _cyclonedx()
    await service._call_scanner_sidecar(target="app", target_type="sbom", scanners=["grype"], sbom_document=sbom)
    await service._call_scanner_sidecar(target="img", target_type="container_image", scanners=["grype"])
    assert sent[0] == {"target": "app", "type": "sbom", "scanners": ["grype"], "sbomDocument": sbom}
    assert "sbomDocument" not in sent[1]


# --------------------------------------------------------------------------
# Pending limit: each queued import holds its document in memory
# --------------------------------------------------------------------------

async def test_a_full_queue_refuses_before_anything_is_written(importer: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services import scan_service as module

    service, targets, scans, started = importer
    monkeypatch.setattr(settings, "sca_sbom_import_max_pending", 2)
    monkeypatch.setattr(module, "_pending_sbom_scans", {"a", "b"})
    with pytest.raises(module.SbomImportQueueFull):
        await service.import_sbom(sbom_data=_cyclonedx(), scanners=["grype"])
    assert targets.upserted == [] and scans.inserted == [] and started == []
    # The local-DB path holds nothing after the request: no limit.
    async def stop(_doc: Any) -> str:
        raise _Stop

    monkeypatch.setattr(scans, "insert", stop)
    with pytest.raises(_Stop):
        await service.import_sbom(sbom_data=_cyclonedx(), scanners=[])


async def test_a_finished_import_leaves_the_queue(importer: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from app.services import scan_service as module

    service, _targets, _scans, _started = importer
    monkeypatch.setattr(module, "_pending_sbom_scans", set())
    gate = asyncio.Event()

    async def held(**_kwargs: Any) -> None:
        await gate.wait()

    monkeypatch.setattr(service, "_run_scan_background", held)
    await service.import_sbom(sbom_data=_cyclonedx(), scanners=["grype"])
    assert module._pending_sbom_scans == {"scan-1"}
    gate.set()
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert module._pending_sbom_scans == set()


def test_the_api_answers_429_when_the_queue_is_full(monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.v1 import scans as api
    from app.core import write_auth
    from app.services.scan_service import SbomImportQueueFull, get_scan_service

    class _Full:
        async def import_sbom(self, **_kwargs: Any) -> None:
            raise SbomImportQueueFull("busy")

    app = FastAPI()
    app.include_router(api.router, prefix="/scans")
    app.dependency_overrides[get_scan_service] = lambda: _Full()
    app.dependency_overrides[write_auth.require_target_write_sbom_import] = lambda: None
    app.dependency_overrides[write_auth.require_target_write_sbom_upload] = lambda: None
    client = TestClient(app)
    assert client.post("/scans/import-sbom", json={"sbom": _cyclonedx(), "scanners": ["grype"]}).status_code == 429
    files = {"file": ("bom.json", b'{"bomFormat": "CycloneDX"}', "application/json")}
    assert client.post("/scans/import-sbom/upload", params={"scanners": "grype"}, files=files).status_code == 429
    assert client.post("/scans/import-sbom/upload", params={"scanners": "syft"}, files=files).status_code == 400
