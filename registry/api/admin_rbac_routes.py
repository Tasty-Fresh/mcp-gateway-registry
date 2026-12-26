"""Admin API for local users, role bindings, and effective permissions.

All endpoints are administrator-only except ``/api/me/effective-permissions``,
which is self-only. The admin surface is intentionally small:

* list/search local users (``gateway_users``), status and last seen;
* enable/disable a user (the local kill switch);
* list, assign, and remove per-user role bindings;
* inspect the resolved role grants and effective catalogue for a user;
* explicitly provision the virtual reachability rule (an audited config write).

No endpoint calls Microsoft Graph. Entra remains the source of truth for group
membership; the local record stores the last scope-relevant groups observed by
``/validate`` so an administrator can see a useful, explicitly non-live view.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from registry.audit.context import set_audit_action
from registry.auth.csrf import verify_csrf_token_flexible
from registry.auth.dependencies import nginx_proxied_auth
from registry.authz.policy import Identity
from registry.authz.service import (
    BASELINE_CONSUMER_ROLE,
    VIRTUAL_REACHABILITY_SERVER,
    LastAdminError,
    RBACProvisioningError,
    UnknownRoleError,
    get_rbac_service,
    identity_from_claims,
)
from registry.repositories.factory import get_scope_repository

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", tags=["Admin RBAC"])
me_router = APIRouter(prefix="/me", tags=["Effective Permissions"])


class StatusUpdateRequest(BaseModel):
    """Enable or disable a local user."""

    status: str = Field(..., pattern="^(active|disabled)$")
    reason: str = Field(default="", max_length=500)


class RoleAssignRequest(BaseModel):
    """Assign a role binding to a user."""

    role: str = Field(..., min_length=1, max_length=200)
    expires_at: datetime | None = None
    note: str = Field(default="", max_length=500)


class ReachabilityRequest(BaseModel):
    """Explicitly provision a virtual reachability rule into a role."""

    role: str = Field(default=BASELINE_CONSUMER_ROLE, min_length=1, max_length=200)
    virtual_path: str = Field(default=VIRTUAL_REACHABILITY_SERVER, min_length=1, max_length=200)


def _require_admin(
    user_context: dict | None,
) -> None:
    if not user_context:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if not user_context.get("is_admin"):
        raise HTTPException(status_code=403, detail="Administrator permissions are required")


def _actor(user_context: dict) -> str:
    """Stable actor identifier for audit fields."""
    tenant_id = user_context.get("tenant_id") or ""
    object_id = user_context.get("object_id") or ""
    if tenant_id and object_id:
        return f"{tenant_id}:{object_id}"
    return str(user_context.get("username") or "")


def _identity_or_404(
    tenant_id: str,
    object_id: str,
) -> Identity:
    if not tenant_id.strip() or not object_id.strip():
        raise HTTPException(status_code=400, detail="tenant_id and object_id are required")
    return Identity(tenant_id.strip(), object_id.strip())


def _translate_error(exc: Exception) -> HTTPException:
    if isinstance(exc, UnknownRoleError):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, LastAdminError):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, RBACProvisioningError):
        return HTTPException(status_code=502, detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    logger.exception("Admin RBAC operation failed")
    return HTTPException(status_code=500, detail="RBAC operation failed")


@router.get("/users", summary="List or search local users")
async def list_users(
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    search: str = Query(default="", max_length=200),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Local-index search by UPN, display name, or object id. Admin only."""
    _require_admin(user_context)
    service = get_rbac_service()
    users, total = await service.list_users(search=search, limit=limit, offset=offset)
    return {
        "users": [_public_user(user) for user in users],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/users/{tenant_id}/{object_id}", summary="Get one local user")
async def get_user(
    tenant_id: str,
    object_id: str,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
) -> dict[str, Any]:
    _require_admin(user_context)
    identity = _identity_or_404(tenant_id, object_id)
    user = await get_rbac_service().get_user(identity.tenant_id, identity.object_id)
    if not user:
        raise HTTPException(status_code=404, detail="Local user not found")
    grants = await get_rbac_service().list_role_grants(identity.tenant_id, identity.object_id)
    result = _public_user(user)
    result["bindings"] = grants["bindings"]
    return result


@router.put("/users/{tenant_id}/{object_id}/status", summary="Enable or disable a local user")
async def set_user_status(
    request: Request,
    tenant_id: str,
    object_id: str,
    body: StatusUpdateRequest,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> dict[str, Any]:
    """Disable is the supported emergency revocation: the next ``/validate``
    denies the user even if the Entra token is still valid."""
    _require_admin(user_context)
    identity = _identity_or_404(tenant_id, object_id)
    set_audit_action(
        request,
        "update",
        "user",
        resource_id=identity.key,
        description=f"Set local user status to {body.status}",
        metadata={"status": body.status, "reason": body.reason},
    )
    try:
        updated = await get_rbac_service().set_user_status(
            tenant_id=identity.tenant_id,
            object_id=identity.object_id,
            status=body.status,
            reason=body.reason,
            changed_by=_actor(user_context),
        )
    except Exception as exc:
        raise _translate_error(exc) from exc
    if not updated:
        raise HTTPException(status_code=404, detail="Local user not found")
    return _public_user(updated)


async def _group_roles_by_group(groups: list[str]) -> dict[str, list[str]]:
    """Return the UI contract: observed group -> role/scope names.

    ``get_group_mappings_bulk`` intentionally returns only a union of roles and
    cannot associate a role with the group that granted it. The Local RBAC UI
    renders a group -> roles map, so resolve each observed group explicitly.
    """
    repo = get_scope_repository()
    mapped: dict[str, list[str]] = {}
    for group in groups:
        if not group:
            continue
        roles = await repo.get_group_mappings(group)
        if roles:
            mapped[group] = roles
    return mapped


@router.get("/users/{tenant_id}/{object_id}/roles", summary="View role grants for a user")
async def get_role_grants(
    tenant_id: str,
    object_id: str,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
) -> dict[str, Any]:
    _require_admin(user_context)
    identity = _identity_or_404(tenant_id, object_id)
    groups = await _observed_groups(identity)
    result = await get_rbac_service().list_role_grants(identity.tenant_id, identity.object_id)
    result["group_roles"] = await _group_roles_by_group(groups)
    result["observed_groups"] = groups
    return result


@router.post("/users/{tenant_id}/{object_id}/roles", summary="Assign a role binding")
async def assign_role(
    request: Request,
    tenant_id: str,
    object_id: str,
    body: RoleAssignRequest,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> dict[str, Any]:
    _require_admin(user_context)
    identity = _identity_or_404(tenant_id, object_id)
    set_audit_action(
        request,
        "create",
        "role_binding",
        resource_id=f"{identity.key}:{body.role}",
        description=f"Assign role '{body.role}' to user {identity.key}",
        metadata={"role": body.role, "expires_at": body.expires_at.isoformat() if body.expires_at else None},
    )
    try:
        binding = await get_rbac_service().assign_role(
            tenant_id=identity.tenant_id,
            object_id=identity.object_id,
            role=body.role,
            granted_by=_actor(user_context),
            expires_at=body.expires_at,
            note=body.note,
        )
    except Exception as exc:
        raise _translate_error(exc) from exc
    return binding


@router.delete("/users/{tenant_id}/{object_id}/roles/{role}", summary="Remove a role binding")
async def remove_role(
    request: Request,
    tenant_id: str,
    object_id: str,
    role: str,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> dict[str, Any]:
    """Withdrawal is effective on the next request; no cache is consulted."""
    _require_admin(user_context)
    identity = _identity_or_404(tenant_id, object_id)
    set_audit_action(
        request,
        "delete",
        "role_binding",
        resource_id=f"{identity.key}:{role}",
        description=f"Remove role '{role}' from user {identity.key}",
        metadata={"role": role},
    )
    removed = await get_rbac_service().remove_role(
        tenant_id=identity.tenant_id,
        object_id=identity.object_id,
        role=role,
    )
    if not removed:
        raise HTTPException(status_code=404, detail="Role binding not found")
    return {"removed": True, "role": role, "tenant_id": identity.tenant_id, "object_id": identity.object_id}


@router.get(
    "/users/{tenant_id}/{object_id}/effective-permissions",
    summary="Resolved catalogue and grant source for a user",
)
async def effective_permissions(
    tenant_id: str,
    object_id: str,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
) -> dict[str, Any]:
    """Admin view. Group membership is the last observed subset, not a Graph call."""
    _require_admin(user_context)
    identity = _identity_or_404(tenant_id, object_id)
    groups = await _observed_groups(identity)
    scope_repo = get_scope_repository()
    group_roles = await scope_repo.get_group_mappings_bulk(groups)
    return await get_rbac_service().effective_permissions(identity, group_roles=group_roles)


@router.get("/roles", summary="List roles usable for assignment")
async def list_roles(
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
) -> dict[str, Any]:
    _require_admin(user_context)
    roles = await get_rbac_service().list_bindable_roles()
    return {"roles": roles}


@router.post(
    "/virtual-scopes/{virtual_path:path}/reachability",
    summary="Provision the literal virtual reachability rule",
)
async def provision_virtual_reachability(
    request: Request,
    virtual_path: str,
    body: ReachabilityRequest,
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
    _csrf: Annotated[None, Depends(verify_csrf_token_flexible)] = None,
) -> dict[str, Any]:
    """Explicit audited write of the reachability rule.

    It grants reachability only: a caller must still hold the role, and each
    backend tool is evaluated at the proxying hop. ``/validate`` performs no
    implicit provisioning.
    """
    _require_admin(user_context)
    path = virtual_path.strip("/") or body.virtual_path.strip("/")
    set_audit_action(
        request,
        "update",
        "scope",
        resource_id=f"{body.role}:{path}",
        description=f"Provision virtual reachability rule {path} in role {body.role}",
        metadata={"role": body.role, "virtual_path": path, "tools": ["*"]},
    )
    try:
        return await get_rbac_service().provision_virtual_reachability(
            actor=_actor(user_context),
            role=body.role,
            virtual_path=path,
        )
    except Exception as exc:
        raise _translate_error(exc) from exc


@me_router.get("/effective-permissions", summary="Own resolved catalogue")
async def my_effective_permissions(
    user_context: Annotated[dict, Depends(nginx_proxied_auth)],
) -> dict[str, Any]:
    """Self view. Shows only the caller's allowed set."""
    identity = _identity_from_context(user_context)
    group_roles = list(user_context.get("scopes") or [])
    return await get_rbac_service().effective_permissions(identity, group_roles=group_roles)


def _identity_from_context(
    user_context: dict,
) -> Identity:
    identity = identity_from_claims(user_context)
    if identity is None:
        raise HTTPException(
            status_code=409,
            detail=(
                "Your session carries no canonical Entra (tid, oid) identity; "
                "re-authenticate to view effective permissions"
            ),
        )
    return identity


async def _observed_groups(
    identity: Identity,
) -> list[str]:
    user = await get_rbac_service().get_user(identity.tenant_id, identity.object_id)
    groups = (user or {}).get("last_groups")
    if not isinstance(groups, list):
        return []
    return [group for group in groups if isinstance(group, str)]


def _public_user(
    user: dict[str, Any],
) -> dict[str, Any]:
    """Project a user record without internal Mongo-only fields."""
    return {
        "tenant_id": user.get("tenant_id", ""),
        "object_id": user.get("object_id", ""),
        "upn": user.get("upn", ""),
        "display_name": user.get("display_name", ""),
        "status": user.get("status", "unknown"),
        "status_reason": user.get("status_reason", ""),
        "status_changed_by": user.get("status_changed_by", ""),
        "status_changed_at": user.get("status_changed_at"),
        "first_seen_at": user.get("first_seen_at"),
        "last_seen_at": user.get("last_seen_at"),
        "last_groups": user.get("last_groups", []),
    }
