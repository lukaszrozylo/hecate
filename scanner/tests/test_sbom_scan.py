"""/scan with type "sbom": an imported SBOM matched by Trivy and Grype.

The document goes to a temp file the sidecar owns; the scanners get only that
path, and the file is removed after the call.
"""
from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient

import app.main as main
import app.scanners as scanners
from app.models import ScannerResult

SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [{"type": "operating-system", "name": "debian", "version": "12"}],
}


@pytest.fixture
def client(monkeypatch):
    seen: list[dict] = []

    async def fake_run_scanner(scanner_name, target, target_type, source_dir=None, sbom_path=None):
        entry = {"scanner": scanner_name, "target": target, "type": target_type, "source_dir": source_dir, "path": sbom_path}
        if sbom_path:
            with open(sbom_path) as f:
                entry["content"] = json.load(f)
        seen.append(entry)
        return ScannerResult(scanner=scanner_name, format=f"{scanner_name}-json", report={"ok": True})

    async def no_digest(_target):
        raise AssertionError("an SBOM scan has no image digest to look up")

    monkeypatch.setattr(main, "run_scanner", fake_run_scanner)
    monkeypatch.setattr(main, "get_image_digest", no_digest)
    c = TestClient(main.app)
    c.seen = seen
    return c


def test_an_sbom_scan_runs_on_a_temp_copy_that_is_removed(client):
    resp = client.post("/scan", json={"target": "my app; rm -rf /", "type": "sbom", "scanners": ["grype", "trivy"], "sbomDocument": SBOM})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [r["scanner"] for r in body["results"]] == ["grype", "trivy"]
    assert [s["scanner"] for s in client.seen] == ["grype", "trivy"]
    paths = {s["path"] for s in client.seen}
    assert len(paths) == 1
    path = paths.pop()
    assert os.path.basename(path) == "sbom.json"
    assert all(s["content"] == SBOM and s["type"] == "sbom" and s["source_dir"] is None for s in client.seen)
    # The label is never validated as an image or repo, nor executed.
    assert client.seen[0]["target"] == "my app; rm -rf /"
    assert not os.path.exists(path)
    assert not os.path.exists(os.path.dirname(path))


@pytest.mark.parametrize(
    ("payload", "detail"),
    [
        ({"type": "sbom", "scanners": ["grype"]}, "needs sbomDocument"),
        ({"type": "sbom", "scanners": ["syft"], "sbomDocument": SBOM}, "not supported for an SBOM"),
        ({"type": "sbom", "scanners": ["grype"], "sbomDocument": SBOM, "sourceToken": "t"}, "excludes"),
        ({"type": "container_image", "scanners": ["grype"], "sbomDocument": SBOM}, "only valid for type 'sbom'"),
    ],
)
def test_bad_sbom_requests_are_refused(client, payload, detail):
    resp = client.post("/scan", json={"target": "x", **payload})
    assert resp.status_code == 400
    assert detail in resp.json()["detail"]
    assert client.seen == []


@pytest.mark.asyncio
async def test_trivy_and_grype_get_the_sbom_commands(monkeypatch):
    argv: list[list[str]] = []

    async def fake_run_command(cmd, timeout=None, **_kwargs):
        argv.append(cmd)
        return "{}", "", 0

    monkeypatch.setattr(scanners, "_run_command", fake_run_command)
    trivy = await scanners.run_scanner("trivy", "label", "sbom", sbom_path="/tmp/x/sbom.json")
    grype = await scanners.run_scanner("grype", "label", "sbom", sbom_path="/tmp/x/sbom.json")
    syft = await scanners.run_scanner("syft", "label", "sbom", sbom_path="/tmp/x/sbom.json")
    missing = await scanners.run_scanner("grype", "label", "sbom")
    assert argv == [
        ["trivy", "sbom", "--format", "json", "--quiet", "/tmp/x/sbom.json"],
        ["grype", "sbom:/tmp/x/sbom.json", "-o", "json", "--quiet"],
    ]
    assert (trivy.format, trivy.error) == ("trivy-json", None)
    assert (grype.format, grype.error) == ("grype-json", None)
    assert "cannot scan an SBOM" in syft.error
    assert missing.error == "No SBOM file"
