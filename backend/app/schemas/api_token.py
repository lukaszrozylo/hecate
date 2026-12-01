from __future__ import annotations

from typing import Annotated, Literal, get_args

from pydantic import BaseModel, Field, StringConstraints, field_validator

from app.schemas._utc import UtcDatetime

SCOPE_SCAN_SUBMIT = "scan:submit"
SCOPE_INVENTORY_REPORT = "inventory:report"
# Push SBOMs (hosts, Kubernetes nodes, NeuVector exports) into SBOM-import targets.
SCOPE_SBOM_IMPORT = "sbom:import"
# Push server lists into the inventory's systems (static exports, Ansible, CMDB jobs).
SCOPE_INVENTORY_SYNC = "inventory:sync"

ApiTokenScope = Literal["scan:submit", "inventory:report", "sbom:import", "inventory:sync"]

# Scopes that write into a target. A token's target patterns apply to these only.
TARGET_SCOPES = frozenset({SCOPE_SCAN_SUBMIT, SCOPE_SBOM_IMPORT})
MAX_TARGET_PATTERNS = 20

TargetPattern = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]


class ApiTokenCreateRequest(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    scopes: list[ApiTokenScope] = Field(min_length=1, max_length=len(get_args(ApiTokenScope)))
    targets: list[TargetPattern] = Field(
        default_factory=list,
        max_length=MAX_TARGET_PATTERNS,
        description=(
            "Target id patterns (* and ? wildcards) the token may write to with scan:submit and "
            "sbom:import. Empty: every target."
        ),
    )
    expires_in_days: int | None = Field(default=None, ge=1, le=3650, alias="expiresInDays")
    model_config = {"populate_by_name": True}

    @field_validator("targets")
    @classmethod
    def _printable_patterns(cls, value: list[str]) -> list[str]:
        if any(not pattern.isprintable() for pattern in value):
            raise ValueError("a target pattern contains a control character")
        return value


class ApiTokenResponse(BaseModel):
    id: str
    name: str
    token_prefix: str = Field(alias="tokenPrefix", serialization_alias="tokenPrefix")
    scopes: list[str]
    targets: list[str] = Field(default_factory=list)
    created_at: UtcDatetime = Field(alias="createdAt", serialization_alias="createdAt")
    expires_at: UtcDatetime | None = Field(default=None, alias="expiresAt", serialization_alias="expiresAt")
    last_used_at: UtcDatetime | None = Field(default=None, alias="lastUsedAt", serialization_alias="lastUsedAt")
    expired: bool = False
    model_config = {"populate_by_name": True}


class ApiTokenCreatedResponse(ApiTokenResponse):
    """The one response that carries the token itself. Only its hash is stored."""

    token: str


class ApiTokenListResponse(BaseModel):
    items: list[ApiTokenResponse]
