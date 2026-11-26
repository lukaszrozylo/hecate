"""API tokens for SBOM imports: the sbom:import scope and the target patterns of a token."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import pytest
from fastapi import Depends, FastAPI, File, UploadFile
from fastapi.testclient import TestClient

from app.api.v1 import api_tokens, inventory
from app.api.v1.scans import verify_sca_api_key
from app.core import auth_throttle, write_auth
from app.core.config import settings
from app.core.write_auth import require_token_admin
from app.schemas.scan import ImportSbomRequest, normalize_import_group
from app.services.api_token_service import ApiTokenService, get_api_token_service, token_allows_target
from app.services.audit_service import get_audit_service
from app.services.inventory_service import get_inventory_service
from app.services.scan_service import ScanService, get_scan_service

PASSWORD = "admin-password"
ADMIN = {"X-System-Password": PASSWORD}
ATTEMPTS = auth_throttle._MAX_ATTEMPTS


def _cyclonedx(name: str) -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": name}}, "components": []}


class FakeRepo:
    def __init__(self) -> None:
        self.documents: dict[str, dict[str, Any]] = {}

    async def list_all(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in doc.items() if k != "token_hash"} for doc in self.documents.values()]

    async def insert(self, document: dict[str, Any]) -> None:
        self.documents[document["_id"]] = document

    async def get_by_hash(self, token_hash: str) -> dict[str, Any] | None:
        return next((d for d in self.documents.values() if d["token_hash"] == token_hash), None)

    async def any_with_scope(self, scope: str) -> bool:
        return any(scope in d["scopes"] for d in self.documents.values())

    async def touch(self, token_id: str, used_at: datetime) -> None:
        self.documents[token_id]["last_used_at"] = used_at

    async def delete(self, token_id: str) -> dict[str, Any] | None:
        return self.documents.pop(token_id, None)


class FakeAudit:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    async def record_event(self, job_name: str, **kwargs: Any) -> None:
        self.events.append((job_name, kwargs))


class FakeInventory:
    async def report_versions(self, entries: list[Any], *, reported_by: str | None = None) -> list[Any]:
        return []


class FakeTargets:
    async def get(self, target_id: str) -> dict[str, Any] | None:
        return None


class FakeScanService:
    def __init__(self) -> None:
        self.target_repo = FakeTargets()


@pytest.fixture
def audit() -> FakeAudit:
    return FakeAudit()


@pytest.fixture
def client(audit: FakeAudit, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    service = ApiTokenService(FakeRepo())  # type: ignore[arg-type]

    async def get_service() -> ApiTokenService:
        return service

    monkeypatch.setattr(write_auth, "get_api_token_service", get_service)
    monkeypatch.setattr(settings, "system_password", PASSWORD)
    monkeypatch.setattr(settings, "sca_api_key", "ci-key")
    monkeypatch.setattr(auth_throttle, "_throttle", auth_throttle.AuthThrottle())
    app = FastAPI()
    app.include_router(api_tokens.router, prefix="/api-tokens", dependencies=[Depends(require_token_admin)])
    app.include_router(inventory.report_router, prefix="/inventory")
    app.dependency_overrides[get_api_token_service] = get_service
    app.dependency_overrides[get_audit_service] = lambda: audit
    app.dependency_overrides[get_inventory_service] = lambda: FakeInventory()
    scans = FakeScanService()
    app.dependency_overrides[get_scan_service] = lambda: scans

    @app.post("/scans", dependencies=[Depends(verify_sca_api_key)])
    async def submit() -> dict[str, bool]:
        return {"ok": True}

    @app.post("/import", dependencies=[Depends(write_auth.require_target_write_sbom_import)])
    async def imported() -> dict[str, bool]:
        return {"ok": True}

    @app.post("/upload", dependencies=[Depends(write_auth.require_target_write_sbom_upload)])
    async def uploaded(file: UploadFile = File(...)) -> dict[str, str]:
        # The gate may read the upload first; the handler must still get all of it.
        return {"name": json.loads(await file.read())["metadata"]["component"]["name"]}

    return TestClient(app)


def _create(client: TestClient, *scopes: str, targets: list[str] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"name": "neuvector", "scopes": list(scopes)}
    if targets is not None:
        body["targets"] = targets
    response = client.post("/api-tokens", json=body, headers=ADMIN)
    assert response.status_code == 201, response.text
    return response.json()


def _key(token: dict[str, Any]) -> dict[str, str]:
    return {"X-API-Key": token["token"]}


def _import(client: TestClient, headers: dict[str, str], **body: Any) -> int:
    return client.post("/import", json={"sbom": _cyclonedx("app"), **body}, headers=headers).status_code


def _upload(client: TestClient, headers: dict[str, str], name: str = "app", **params: Any) -> int:
    files = {"file": ("bom.json", json.dumps(_cyclonedx(name)), "application/json")}
    return client.post("/upload", files=files, params=params, headers=headers).status_code


# --- Creating tokens ---


def test_a_token_keeps_its_target_patterns(client: TestClient, audit: FakeAudit) -> None:
    token = _create(client, "sbom:import", targets=[" neuvector:* ", "neuvector:*", "other"])
    assert token["targets"] == ["neuvector:*", "other"]
    assert client.get("/api-tokens", headers=ADMIN).json()["items"][0]["targets"] == ["neuvector:*", "other"]
    assert audit.events[0][1]["result"]["targets"] == ["neuvector:*", "other"]


def test_a_token_without_patterns_lists_none(client: TestClient) -> None:
    assert _create(client, "scan:submit")["targets"] == []


def test_all_three_scopes_fit_in_one_token(client: TestClient) -> None:
    assert _create(client, "scan:submit", "inventory:report", "sbom:import")["scopes"] == [
        "inventory:report", "sbom:import", "scan:submit",
    ]


@pytest.mark.parametrize(
    "targets",
    [[""], ["   "], ["a\nb"], ["x" * 257], [f"t{i}" for i in range(21)]],
)
def test_bad_target_patterns_are_refused(client: TestClient, targets: list[str]) -> None:
    body = {"name": "x", "scopes": ["sbom:import"], "targets": targets}
    assert client.post("/api-tokens", json=body, headers=ADMIN).status_code == 422


# --- sbom:import ---


def test_an_import_token_imports(client: TestClient) -> None:
    token = _create(client, "sbom:import")
    assert _import(client, _key(token)) == 200
    assert _upload(client, _key(token)) == 200


@pytest.mark.parametrize("scope", ["scan:submit", "inventory:report"])
def test_other_scopes_do_not_import(client: TestClient, scope: str) -> None:
    token = _create(client, scope)
    assert _import(client, _key(token)) == 403
    assert _upload(client, _key(token)) == 403


def test_an_import_token_does_not_submit_scans(client: TestClient) -> None:
    token = _create(client, "sbom:import")
    assert client.post("/scans", json={"target": "a/b", "type": "container_image"}, headers=_key(token)).status_code == 403


def test_the_sca_api_key_does_not_import(client: TestClient) -> None:
    # An imported SBOM is content the caller writes: a doctored one hides findings.
    assert _import(client, {"X-API-Key": "ci-key"}) == 401
    assert _upload(client, {"X-API-Key": "ci-key"}) == 401


def test_a_wrong_key_does_not_fall_back_to_the_password_gates(client: TestClient) -> None:
    # Without a key the gate would open for nobody here (system password set), but it must not
    # even look at the password when a key is sent.
    assert _import(client, {"X-API-Key": "hct_wrong", **ADMIN}) == 401


def test_guessing_import_tokens_locks(client: TestClient) -> None:
    for _ in range(ATTEMPTS):
        assert _import(client, {"X-API-Key": "hct_guess"}) == 401
    assert _import(client, {"X-API-Key": "hct_guess"}) == 429


def test_the_password_path_is_unchanged(client: TestClient) -> None:
    assert _import(client, ADMIN) == 200
    assert _import(client, {}) == 401


# --- Target patterns ---


def test_a_restricted_import_token_writes_only_its_targets(client: TestClient) -> None:
    token = _create(client, "sbom:import", targets=["neuvector:*"])
    assert _import(client, _key(token), targetId="neuvector:sandbox/ns/app/c") == 200
    assert _import(client, _key(token), targetId="ghcr.io/org/app") == 403
    # Without a target id the name gives sbom-import-<name>, which the pattern does not cover.
    assert _import(client, _key(token), targetName="neuvector:app") == 403


def test_a_pattern_matches_the_id_the_name_gives(client: TestClient) -> None:
    token = _create(client, "sbom:import", targets=["sbom-import-team-a-*"])
    assert _import(client, _key(token), targetName="Team A app") == 200
    assert _import(client, _key(token), targetName="Team B app") == 403
    assert _upload(client, _key(token), targetName="Team A app") == 200
    assert _upload(client, _key(token), targetName="Team B app") == 403
    # Without targetName the upload is named by the file itself.
    assert _upload(client, _key(token), name="team-a-svc") == 200
    assert _upload(client, _key(token), name="team-b-svc") == 403


def test_a_restricted_check_must_name_a_covered_target(client: TestClient) -> None:
    token = _create(client, "sbom:import", targets=["neuvector:*"])
    assert _import(client, _key(token), targetId="neuvector:x", check=True) == 200
    assert _import(client, _key(token), targetId="other", check=True) == 403


def test_a_target_refusal_is_not_a_guess(client: TestClient) -> None:
    token = _create(client, "sbom:import", targets=["neuvector:*"])
    for _ in range(ATTEMPTS + 1):
        assert _import(client, _key(token), targetId="other") == 403
    assert _import(client, _key(token), targetId="neuvector:x") == 200


def test_a_restricted_scan_token_scans_only_its_targets(client: TestClient) -> None:
    token = _create(client, "scan:submit", targets=["registry.example/team-a/*"])

    def scan(target: str, **extra: Any) -> int:
        body = {"target": target, "type": "container_image", **extra}
        return client.post("/scans", json=body, headers=_key(token)).status_code

    assert scan("registry.example/team-a/app:1.0") == 200
    assert scan("registry.example/team-a/app@sha256:" + "0" * 64) == 200
    assert scan("registry.example/team-b/app:1.0") == 403
    assert scan("registry.example/team-b/app:1.0", check=True) == 403
    assert client.post("/scans", json={"type": "container_image"}, headers=_key(token)).status_code == 403


def test_patterns_do_not_limit_version_reports(client: TestClient) -> None:
    token = _create(client, "inventory:report", targets=["neuvector:*"])
    report = {"items": [{"productSlug": "nginx", "version": "1.30.1"}]}
    assert client.post("/inventory/report", json=report, headers=_key(token)).status_code == 200


@pytest.mark.parametrize(
    ("patterns", "target", "allowed"),
    [
        ([], None, True),
        ([], "anything", True),
        (["neuvector:*"], "neuvector:c/ns/app", True),
        (["neuvector:*"], None, False),
        (["neuvector:*"], "Neuvector:c", False),
        (["neuvector:c?/*"], "neuvector:c1/ns", True),
        (["a", "b/*"], "b/x/y", True),
    ],
)
def test_pattern_matching(patterns: list[str], target: str | None, allowed: bool) -> None:
    assert token_allows_target({"targets": patterns}, target) is allowed


# --- The group an import sets ---


@pytest.mark.parametrize(("value", "expected"), [(None, None), ("", None), ("  ", None), (" c/ns ", "c/ns")])
def test_import_group_is_trimmed(value: str | None, expected: str | None) -> None:
    assert normalize_import_group(value) == expected
    assert ImportSbomRequest(sbom={}, group=value).group == expected


@pytest.mark.parametrize("value", ["a\nb", "x" * 201])
def test_bad_import_groups_are_refused(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_import_group(value)
    with pytest.raises(ValueError):
        ImportSbomRequest(sbom={}, group=value)


class _Stop(Exception):
    pass


class _TargetRepo:
    def __init__(self, existing: dict[str, Any] | None) -> None:
        self.existing = existing
        self.upserted: list[Any] = []
        self.groups: list[tuple[str, str | None]] = []

    async def get(self, target_id: str) -> dict[str, Any] | None:
        return self.existing

    async def upsert(self, doc: Any) -> None:
        self.upserted.append(doc)

    async def update_group(self, target_id: str, group: str | None) -> bool:
        self.groups.append((target_id, group))
        return True


class _ScanRepo:
    async def insert(self, doc: Any) -> str:
        raise _Stop  # the target part is done; the rest of the import is not under test here


async def _import_group(existing: dict[str, Any] | None, group: str | None, check: bool = False) -> _TargetRepo:
    targets = _TargetRepo(existing)
    service = ScanService(
        target_repo=targets, scan_repo=_ScanRepo(), finding_repo=None, sbom_repo=None, layer_repo=None,
        audit_service=None,
    )
    with pytest.raises(_Stop):
        await service.import_sbom(sbom_data=_cyclonedx("app"), target_id="neuvector:x", group=group, check=check)
    return targets


async def test_a_new_target_gets_the_group() -> None:
    targets = await _import_group(None, "c/ns")
    assert targets.upserted[0].group == "c/ns"


async def test_an_existing_target_follows_the_group() -> None:
    targets = await _import_group({"_id": "neuvector:x", "group": "c/old"}, "c/ns")
    assert targets.groups == [("neuvector:x", "c/ns")]


@pytest.mark.parametrize("group", [None, "c/ns"])
async def test_an_unchanged_or_missing_group_writes_nothing(group: str | None) -> None:
    targets = await _import_group({"_id": "neuvector:x", "group": "c/ns"}, group)
    assert targets.groups == [] and targets.upserted == []


async def test_a_check_sets_no_group() -> None:
    targets = await _import_group(None, "c/ns", check=True)
    assert targets.groups == [] and targets.upserted == []
