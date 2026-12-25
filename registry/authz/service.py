"""Orchestration for local role resolution, assignment, and inspection.

Role *resolution* lives here and is called by the auth-server on every human
request: it reads the current user status and active bindings from MongoDB and
unions them with the group-derived roles the auth-server already computed. There
is deliberately no permission cache, so a withdrawal is effective on the next
request.

The registry admin API reuses the same module to assign bindings and to compute
an effective-permission view from the same policy primitives the auth-server
uses for enforcement.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Mapping, Sequence

from ..repositories.factory import get_scope_repository
from .policy import (
    Identity,
    ServerCatalogue,
    allowed_tools,
    evaluate,
    resolve_server_catalogue,
    server_names_match,
)
from .store import (
    GatewayUserRepository,
    RoleBindingRepository,
    USER_STATUS_ACTIVE,
)

logger = logging.getLogger(__name__)

# The one baseline consumer role and the Entra admin role are named constants so
# code, seed scripts and tests cannot drift on the literal.
BASELINE_CONSUMER_ROLE = "gateway-consumer"
ADMIN_ROLE = "registry-admins"
VIRTUAL_REACHABILITY_SERVER = "virtual/tasty"
VIRTUAL_REACHABILITY_METHODS: tuple[str, ...] = ("initialize", "tools/list", "tools/call")


@dataclass
class RoleResolution:
    """The roles a caller may use for one request.

    Attributes:
        roles: Role names, group-derived first then bindings, de-duplicated.
        sources: Role -> ``"group"`` and/or ``"binding"``.
        bindings: Active binding documents (grant metadata for audit/view).
        status: ``active`` / ``disabled`` / ``unknown`` (no local record).
        denied: True when a local record says the user is not active.
        reason: Stable denial reason when ``denied`` is true.
    """

    roles: list[str] = field(default_factory=list)
    sources: dict[str, list[str]] = field(default_factory=dict)
    bindings: list[dict[str, Any]] = field(default_factory=list)
    status: str = "unknown"
    denied: bool = False
    reason: str = ""

    def add_source(self, role: str, source: str) -> None:
        existing = self.sources.setdefault(role, [])
        if source not in existing:
            existing.append(source)


def identity_from_claims(
    claims: Mapping[str, Any] | None,
) -> Identity | None:
    """Extract the canonical Entra ``(tid, oid)`` identity from claims.

    Returns None when either half is missing. A human request without both is
    not eligible for local role bindings (fail-closed for those grants); it can
    still receive group-derived roles where the caller's path supports groups.
    """
    if not isinstance(claims, Mapping):
        return None
    tenant_id = claims.get("tid")
    object_id = claims.get("oid")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        return None
    if not isinstance(object_id, str) or not object_id.strip():
        return None
    return Identity(tenant_id.strip(), object_id.strip())


class RBACService:
    """Local RBAC operations over the two collections and ``mcp_scopes``."""

    def __init__(
        self,
        user_repo: GatewayUserRepository | None = None,
        binding_repo: RoleBindingRepository | None = None,
    ) -> None:
        self._users = user_repo or GatewayUserRepository()
        self._bindings = binding_repo or RoleBindingRepository()

    # ------------------------------------------------------------------ #
    # Enforcement-side resolution (auth-server)
    # ------------------------------------------------------------------ #

    async def record_user_seen(
        self,
        identity: Identity,
        *,
        upn: str = "",
        display_name: str = "",
        groups: Sequence[str] | None = None,
        seen_at: datetime | None = None,
    ) -> None:
        """Best-effort first-seen/last-seen touch. Never grants anything."""
        try:
            await self._users.upsert_seen(
                tenant_id=identity.tenant_id,
                object_id=identity.object_id,
                upn=upn,
                display_name=display_name,
                groups=list(groups or []),
                seen_at=seen_at,
            )
        except Exception as exc:
            # A local-record write failure must not 500 an otherwise valid
            # request. Status/bindings are read from the same store, so a
            # persistent failure still fails closed for bindings.
            logger.warning("record_user_seen failed: %s", exc)

    async def resolve_roles(
        self,
        identity: Identity | None,
        group_roles: Sequence[str] | None,
        *,
        now: datetime | None = None,
    ) -> RoleResolution:
        """Union group-derived roles with active local bindings.

        No cache: the user status and binding list are read from MongoDB on
        every call. A disabled user is denied before any role is returned.
        """
        resolution = RoleResolution()
        for role in group_roles or []:
            if role and role not in resolution.roles:
                resolution.roles.append(role)
                resolution.add_source(role, "group")

        if identity is None:
            return resolution

        status, denied = await self._read_status(identity)
        resolution.status = status
        if denied:
            resolution.denied = True
            resolution.reason = "user_disabled"
            resolution.roles = []
            resolution.sources = {}
            return resolution

        try:
            bindings = await self._bindings.list_active_for_user(
                identity.tenant_id,
                identity.object_id,
                now=now,
            )
        except Exception as exc:
            # Local bindings are an entitlement source. If their store cannot be
            # read, fail closed for the binding-derived grants only: group roles
            # already resolved are not affected, but no binding grant is added.
            logger.error("resolve_roles: binding lookup failed: %s", exc)
            bindings = []

        resolution.bindings = bindings
        for binding in bindings:
            role = binding.get("role")
            if not isinstance(role, str) or not role:
                continue
            if role not in resolution.roles:
                resolution.roles.append(role)
            resolution.add_source(role, "binding")
        return resolution

    async def _read_status(
        self,
        identity: Identity,
    ) -> tuple[str, bool]:
        """Return (status, disabled). Fail-closed on unknown status values."""
        try:
            record = await self._users.get(identity.tenant_id, identity.object_id)
        except Exception as exc:
            # The local status store being unreachable is not evidence that a
            # user is disabled, but we cannot prove they are active either.
            logger.error("resolve_roles: user status lookup failed: %s", exc)
            return "unknown", False
        if not record:
            return "unknown", False
        status = record.get("status")
        if status == USER_STATUS_ACTIVE:
            return USER_STATUS_ACTIVE, False
        return str(status or "unknown"), True

    # ------------------------------------------------------------------ #
    # Admin operations
    # ------------------------------------------------------------------ #

    async def list_users(
        self,
        *,
        search: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        return await self._users.list_users(search=search, limit=limit, offset=offset)

    async def get_user(
        self,
        tenant_id: str,
        object_id: str,
    ) -> dict[str, Any] | None:
        return await self._users.get(tenant_id, object_id)

    async def set_user_status(
        self,
        *,
        tenant_id: str,
        object_id: str,
        status: str,
        reason: str,
        changed_by: str,
    ) -> dict[str, Any] | None:
        """Disable/enable a user, refusing to disable the last bound admin."""
        if status != USER_STATUS_ACTIVE:
            is_admin = await self._has_active_binding(tenant_id, object_id, ADMIN_ROLE)
            if is_admin:
                remaining = await self._bindings.count_active_for_role(ADMIN_ROLE)
                if remaining <= 1:
                    raise LastAdminError(
                        "Refusing to disable the last user holding the registry-admins binding"
                    )
        return await self._users.set_status(
            tenant_id=tenant_id,
            object_id=object_id,
            status=status,
            reason=reason,
            changed_by=changed_by,
        )

    async def _has_active_binding(
        self,
        tenant_id: str,
        object_id: str,
        role: str,
    ) -> bool:
        bindings = await self._bindings.list_active_for_user(tenant_id, object_id)
        return any(b.get("role") == role for b in bindings)

    async def list_role_grants(
        self,
        tenant_id: str,
        object_id: str,
    ) -> dict[str, Any]:
        """Bindings for a user plus the role documents they resolve to."""
        bindings = await self._bindings.list_for_user(tenant_id, object_id)
        role_names = sorted({b.get("role") for b in bindings if isinstance(b.get("role"), str) and b.get("role")})
        scope_repo = get_scope_repository()
        rules = await scope_repo.get_server_scopes_bulk(role_names)
        return {
            "tenant_id": tenant_id,
            "object_id": object_id,
            "bindings": bindings,
            "roles": [
                {"role": role, "server_access": rules.get(role, [])} for role in role_names
            ],
        }

    async def assign_role(
        self,
        *,
        tenant_id: str,
        object_id: str,
        role: str,
        granted_by: str,
        expires_at: datetime | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        scope_repo = get_scope_repository()
        exists = await scope_repo.get_server_scopes(role)
        if not exists:
            raise UnknownRoleError(f"Role '{role}' does not exist or grants no server access")
        return await self._bindings.assign(
            tenant_id=tenant_id,
            object_id=object_id,
            role=role,
            granted_by=granted_by,
            expires_at=expires_at,
            note=note,
        )

    async def remove_role(
        self,
        *,
        tenant_id: str,
        object_id: str,
        role: str,
    ) -> bool:
        return await self._bindings.remove(
            tenant_id=tenant_id,
            object_id=object_id,
            role=role,
        )

    async def list_bindable_roles(self) -> list[dict[str, Any]]:
        scope_repo = get_scope_repository()
        names = await scope_repo.list_scope_names()
        rules = await scope_repo.get_server_scopes_bulk(names)
        return [
            {"role": name, "server_access": rules.get(name, [])}
            for name in sorted(names)
        ]

    # ------------------------------------------------------------------ #
    # Effective permissions (admin view + self view)
    # ------------------------------------------------------------------ #

    async def effective_permissions(
        self,
        identity: Identity,
        *,
        group_roles: Sequence[str] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Resolved catalogue and grant source, from the enforcement policy.

        The same :mod:`registry.authz.policy` functions that decide a call build
        this view, so the view cannot drift from enforcement.
        """
        user = await self._users.get(identity.tenant_id, identity.object_id)
        status = (user or {}).get("status") or "unknown"
        resolution = await self.resolve_roles(identity, group_roles, now=now)
        scope_repo = get_scope_repository()
        rules = await scope_repo.get_server_scopes_bulk(resolution.roles)

        catalogue = resolve_server_catalogue(rules, resolution.roles)
        servers = self._catalogue_to_view(catalogue, rules, resolution.roles)
        virtual = await self._virtual_view(identity, rules, resolution.roles)

        return {
            "identity": {
                "tenant_id": identity.tenant_id,
                "object_id": identity.object_id,
                "upn": (user or {}).get("upn", ""),
                "display_name": (user or {}).get("display_name", ""),
                "status": status,
                "disabled": resolution.denied,
            },
            "roles": [
                {
                    "role": role,
                    "sources": resolution.sources.get(role, []),
                }
                for role in resolution.roles
            ],
            "denied_reason": resolution.reason,
            "servers": servers,
            "virtual": virtual,
            "computed_at": (now or datetime.now(UTC)).astimezone(UTC).isoformat(),
        }

    def _catalogue_to_view(
        self,
        catalogue: ServerCatalogue,
        rules: Mapping[str, Sequence[Mapping[str, Any]]],
        roles: Sequence[str],
    ) -> list[dict[str, Any]]:
        servers: list[dict[str, Any]] = []
        for server, tools in sorted(catalogue.servers.items()):
            grants = allowed_tools(rules, roles, server)
            if tools == {"*"}:
                source = grants[0].role if grants else ""
                tool_view = [{"tool": "*", "allowed": True, "source": source}]
            else:
                tool_view = [
                    {"tool": grant.tool, "allowed": True, "source": grant.role}
                    for grant in grants
                ]
            servers.append({"server": server, "tools": tool_view})
        if catalogue.wildcard:
            servers.append(
                {
                    "server": "*",
                    "tools": [{"tool": "*", "allowed": True, "source": "wildcard"}],
                }
            )
        return servers

    async def _virtual_view(
        self,
        identity: Identity,
        rules: Mapping[str, Sequence[Mapping[str, Any]]],
        roles: Sequence[str],
    ) -> list[dict[str, Any]]:
        """Map virtual-server tool aliases to backend grants.

        Aliases are presentation only; each entry reports the backend
        ``(server, tool)`` decision. When the virtual server cannot be read the
        view is empty rather than fabricated.
        """
        try:
            from ..repositories.factory import get_virtual_server_repository

            repo = get_virtual_server_repository()
            configs = await repo.list_all()
        except Exception as exc:
            logger.warning("effective_permissions: virtual server lookup failed: %s", exc)
            return []

        view: list[dict[str, Any]] = []
        for config in configs:
            path = getattr(config, "path", None) or getattr(config, "server_name", "")
            mappings = getattr(config, "tool_mappings", None) or []
            for mapping in mappings:
                alias = getattr(mapping, "alias", None) or (
                    mapping.get("alias") if isinstance(mapping, Mapping) else None
                )
                backend = getattr(mapping, "backend_server_path", None) or (
                    mapping.get("backend_server_path") if isinstance(mapping, Mapping) else None
                )
                tool = getattr(mapping, "tool_name", None) or (
                    mapping.get("tool_name") if isinstance(mapping, Mapping) else None
                )
                if not (alias and backend and tool):
                    continue
                decision = evaluate(rules, roles, "tools/call", backend, tool)
                view.append(
                    {
                        "virtual": path,
                        "alias": alias,
                        "backend": backend,
                        "tool": tool,
                        "allowed": decision.allowed,
                        "source": decision.role or "",
                    }
                )
        return view

    # ------------------------------------------------------------------ #
    # Virtual reachability provisioning
    # ------------------------------------------------------------------ #

    async def provision_virtual_reachability(
        self,
        *,
        actor: str,
        role: str = BASELINE_CONSUMER_ROLE,
        virtual_path: str = VIRTUAL_REACHABILITY_SERVER,
    ) -> dict[str, Any]:
        """Explicitly write the literal virtual reachability rule.

        This is a reachability gate, not a grant: a user still needs this role
        assigned, and every backend tool call is still evaluated against the
        caller's roles. Idempotent: an existing rule is reported without a
        second write. ``/validate`` never performs this provisioning.
        """
        scope_repo = get_scope_repository()
        existing = await scope_repo.get_server_scopes(role)
        if not existing and not await scope_repo.list_scope_names():
            raise UnknownRoleError(f"Role '{role}' does not exist")

        already = any(
            server_names_match(rule.get("server"), virtual_path)
            for rule in existing
            if isinstance(rule, Mapping)
        )
        if not already:
            added = await scope_repo.add_server_scope(
                virtual_path,
                role,
                list(VIRTUAL_REACHABILITY_METHODS),
                ["*"],
            )
            if not added:
                raise RBACProvisioningError(
                    f"Failed to write reachability rule for '{virtual_path}' to '{role}'"
                )
            logger.info(
                "Provisioned virtual reachability rule role=%s server=%s actor=%s",
                role,
                virtual_path,
                actor,
            )
        return {
            "role": role,
            "server": virtual_path,
            "methods": list(VIRTUAL_REACHABILITY_METHODS),
            "tools": ["*"],
            "already_present": already,
            "actor": actor,
        }


class RBACError(Exception):
    """Base error for admin RBAC operations."""


class UnknownRoleError(RBACError):
    """The role does not exist as a scope document."""


class LastAdminError(RBACError):
    """The operation would remove the last locally-bound administrator."""


class RBACProvisioningError(RBACError):
    """A provisioning write failed."""


_service: RBACService | None = None


def get_rbac_service() -> RBACService:
    """Return the process-wide RBAC service singleton."""
    global _service
    if _service is None:
        _service = RBACService()
    return _service


def reset_rbac_service() -> None:
    """Test hook: drop the singleton so injected repositories take effect."""
    global _service
    _service = None
