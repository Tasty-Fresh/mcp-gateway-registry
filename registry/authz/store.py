"""Local RBAC collections: ``gateway_users`` and ``user_role_bindings``.

Two collections, no credentials, no passwords. A user record is created on the
first successful human authentication and grants nothing by itself. A role is
granted only by an explicit binding (or by an existing group -> ``mcp_scopes``
mapping, which is unchanged). Together they implement default-deny without a
pre-provisioning workflow.

Both repositories take an optional collection-like object so unit tests can
drive them with an in-memory async fake. In production the collection comes from
the shared DocumentDB/Mongo client and the indexes are created lazily, so a
deployment that upgrades the application before running the init script still
ends up with the right indexes on first use.
"""

from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Protocol

logger = logging.getLogger(__name__)

GATEWAY_USERS_COLLECTION = "gateway_users"
USER_ROLE_BINDINGS_COLLECTION = "user_role_bindings"

USER_STATUS_ACTIVE = "active"
USER_STATUS_DISABLED = "disabled"
USER_STATUSES: frozenset[str] = frozenset((USER_STATUS_ACTIVE, USER_STATUS_DISABLED))


class AsyncCollection(Protocol):
    """The small subset of ``AsyncIOMotorCollection`` used here."""

    async def create_index(self, keys, **kwargs) -> Any: ...
    async def find_one(self, filter, *args, **kwargs) -> Any: ...
    def find(self, filter, *args, **kwargs) -> Any: ...
    async def insert_one(self, document) -> Any: ...
    async def update_one(self, filter, update, *args, **kwargs) -> Any: ...
    async def delete_one(self, filter) -> Any: ...
    async def count_documents(self, filter) -> Any: ...


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(UTC).isoformat()


def user_key(
    tenant_id: str,
    object_id: str,
) -> str:
    """Canonical ``_id`` for a user record.

    Uses ``:`` rather than the audit ``canonical_id`` ``@`` form so the key is
    unambiguous and stable for lookup. Both halves come from the Entra token.
    """
    return f"{tenant_id}:{object_id}"


def _coerce_identity(
    tenant_id: str,
    object_id: str,
) -> None:
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required")
    if not isinstance(object_id, str) or not object_id.strip():
        raise ValueError("object_id is required")


class GatewayUserRepository:
    """Persistence for the local user/status record."""

    def __init__(self, collection: AsyncCollection | None = None) -> None:
        self._collection = collection
        self._indexes_created = collection is not None

    async def _get_collection(self) -> AsyncCollection:
        if self._collection is None:
            from ..repositories.documentdb.client import (
                get_collection_name,
                get_documentdb_client,
            )

            db = await get_documentdb_client()
            self._collection = db[get_collection_name(GATEWAY_USERS_COLLECTION)]
        await self.ensure_indexes()
        return self._collection

    async def ensure_indexes(self) -> None:
        """Create the identity/lookup indexes once per process."""
        if self._indexes_created or self._collection is None:
            return
        collection = self._collection
        try:
            await collection.create_index(
                [("tenant_id", 1), ("object_id", 1)],
                name="uniq_tenant_object",
                unique=True,
            )
            await collection.create_index([("upn", 1)], name="upn_idx")
            await collection.create_index([("display_name", 1)], name="display_name_idx")
            await collection.create_index(
                [("status", 1), ("last_seen_at", -1)],
                name="status_last_seen_idx",
            )
        except Exception as exc:  # pragma: no cover - exercised only on live stores
            logger.warning("gateway_users index creation failed: %s", exc)
        self._indexes_created = True

    async def get(
        self,
        tenant_id: str,
        object_id: str,
    ) -> dict[str, Any] | None:
        """Return the user record, or None when never seen."""
        _coerce_identity(tenant_id, object_id)
        collection = await self._get_collection()
        return await collection.find_one({"_id": user_key(tenant_id, object_id)})

    async def upsert_seen(
        self,
        *,
        tenant_id: str,
        object_id: str,
        upn: str = "",
        display_name: str = "",
        groups: list[str] | None = None,
        seen_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Create-or-touch the record. Never changes ``status``.

        ``$setOnInsert`` makes first-seen idempotent and keeps an operator's
        disable decision from being undone by a later login. ``last_groups`` is
        the already-filtered (scope-relevant) group list from the caller; it is
        stored so the admin effective-permission view has a non-live group
        source instead of calling Microsoft Graph.
        """
        _coerce_identity(tenant_id, object_id)
        now = seen_at or _utcnow()
        seen_iso = _iso(now)
        key = user_key(tenant_id, object_id)
        update: dict[str, Any] = {
            "$set": {
                "tenant_id": tenant_id,
                "object_id": object_id,
                "upn": upn or "",
                "display_name": display_name or "",
                "last_seen_at": seen_iso,
                "last_groups": list(groups or []),
            },
            "$setOnInsert": {
                "status": USER_STATUS_ACTIVE,
                "status_reason": "",
                "status_changed_by": "",
                "status_changed_at": None,
                "first_seen_at": seen_iso,
            },
        }
        collection = await self._get_collection()
        result = await collection.update_one({"_id": key}, update, upsert=True)
        if getattr(result, "upserted_id", None):
            logger.info("Created gateway user record for tenant-scoped identity")
        return {
            "_id": key,
            "tenant_id": tenant_id,
            "object_id": object_id,
            "upn": upn or "",
            "display_name": display_name or "",
            "status": USER_STATUS_ACTIVE,
            "first_seen_at": seen_iso,
            "last_seen_at": seen_iso,
            "last_groups": list(groups or []),
        }

    async def list_users(
        self,
        *,
        search: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """List/search local users by UPN, display name, or object id.

        Uses a case-insensitive regex on the local index. No Graph call, so no
        ``User.Read.All`` permission is required for the admin console.
        """
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        query: dict[str, Any] = {}
        term = (search or "").strip()
        if term:
            pattern = re.compile(re.escape(term), re.IGNORECASE)
            query = {
                "$or": [
                    {"upn": pattern},
                    {"display_name": pattern},
                    {"object_id": pattern},
                    {"tenant_id": pattern},
                ]
            }
        collection = await self._get_collection()
        total = await collection.count_documents(query)
        cursor = collection.find(query).sort("last_seen_at", -1).skip(offset).limit(limit)
        users: list[dict[str, Any]] = []
        async for doc in cursor:
            users.append(doc)
        return users, total

    async def set_status(
        self,
        *,
        tenant_id: str,
        object_id: str,
        status: str,
        reason: str,
        changed_by: str,
    ) -> dict[str, Any] | None:
        """Set status. Returns the updated record, or None if it does not exist."""
        if status not in USER_STATUSES:
            raise ValueError(f"invalid user status: {status!r}")
        _coerce_identity(tenant_id, object_id)
        collection = await self._get_collection()
        now = _iso(_utcnow())
        result = await collection.update_one(
            {"_id": user_key(tenant_id, object_id)},
            {
                "$set": {
                    "status": status,
                    "status_reason": reason or "",
                    "status_changed_by": changed_by or "",
                    "status_changed_at": now,
                }
            },
        )
        if getattr(result, "matched_count", 0) == 0:
            return None
        return await self.get(tenant_id, object_id)

    async def is_disabled(
        self,
        tenant_id: str,
        object_id: str,
    ) -> bool:
        """Fail-closed status check used by ``/validate``.

        A missing record is not disabled (the caller simply has no local
        bindings). A record whose ``status`` is anything other than the literal
        ``active`` is treated as disabled, so an unexpected value cannot fail
        open.
        """
        record = await self.get(tenant_id, object_id)
        if not record:
            return False
        return record.get("status") != USER_STATUS_ACTIVE


class RoleBindingRepository:
    """Persistence for per-user role assignments."""

    def __init__(self, collection: AsyncCollection | None = None) -> None:
        self._collection = collection
        self._indexes_created = collection is not None

    async def _get_collection(self) -> AsyncCollection:
        if self._collection is None:
            from ..repositories.documentdb.client import (
                get_collection_name,
                get_documentdb_client,
            )

            db = await get_documentdb_client()
            self._collection = db[get_collection_name(USER_ROLE_BINDINGS_COLLECTION)]
        await self.ensure_indexes()
        return self._collection

    async def ensure_indexes(self) -> None:
        if self._indexes_created or self._collection is None:
            return
        collection = self._collection
        try:
            await collection.create_index(
                [("tenant_id", 1), ("object_id", 1), ("role", 1)],
                name="uniq_identity_role",
                unique=True,
            )
            await collection.create_index(
                [("tenant_id", 1), ("object_id", 1)],
                name="identity_idx",
            )
            await collection.create_index([("role", 1)], name="role_idx")
            await collection.create_index([("expires_at", 1)], name="expires_at_idx")
        except Exception as exc:  # pragma: no cover - exercised only on live stores
            logger.warning("user_role_bindings index creation failed: %s", exc)
        self._indexes_created = True

    async def list_active_for_user(
        self,
        tenant_id: str,
        object_id: str,
        *,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Active (unexpired) bindings for one identity.

        Expiry is evaluated at read time, so an expired binding is treated as
        absent even before any cleanup job deletes it.
        """
        _coerce_identity(tenant_id, object_id)
        current = now or _utcnow()
        collection = await self._get_collection()
        cursor = collection.find(
            {
                "tenant_id": tenant_id,
                "object_id": object_id,
                "$or": [{"expires_at": None}, {"expires_at": {"$gt": _iso(current)}}],
            }
        )
        bindings: list[dict[str, Any]] = []
        async for doc in cursor:
            bindings.append(doc)
        return bindings

    async def list_for_user(
        self,
        tenant_id: str,
        object_id: str,
    ) -> list[dict[str, Any]]:
        """Every binding, including expired ones (admin display)."""
        _coerce_identity(tenant_id, object_id)
        collection = await self._get_collection()
        cursor = collection.find({"tenant_id": tenant_id, "object_id": object_id})
        bindings: list[dict[str, Any]] = []
        async for doc in cursor:
            bindings.append(doc)
        return bindings

    async def assign(
        self,
        *,
        tenant_id: str,
        object_id: str,
        role: str,
        granted_by: str,
        expires_at: datetime | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        """Create or refresh a binding. Idempotent for the same (identity, role)."""
        _coerce_identity(tenant_id, object_id)
        if not role or not role.strip():
            raise ValueError("role is required")
        collection = await self._get_collection()
        now = _utcnow()
        binding_id = uuid.uuid4().hex
        update = {
            "$set": {
                "tenant_id": tenant_id,
                "object_id": object_id,
                "role": role,
                "granted_by": granted_by or "",
                "granted_at": _iso(now),
                "expires_at": _iso(expires_at) if expires_at else None,
                "note": note or "",
            },
            "$setOnInsert": {"_id": binding_id},
        }
        result = await collection.update_one(
            {"tenant_id": tenant_id, "object_id": object_id, "role": role},
            update,
            upsert=True,
        )
        return {
            "_id": getattr(result, "upserted_id", None) or binding_id,
            "tenant_id": tenant_id,
            "object_id": object_id,
            "role": role,
            "granted_by": granted_by or "",
            "granted_at": _iso(now),
            "expires_at": _iso(expires_at) if expires_at else None,
            "note": note or "",
        }

    async def remove(
        self,
        *,
        tenant_id: str,
        object_id: str,
        role: str,
    ) -> bool:
        """Remove one binding. Returns True when a row was deleted."""
        _coerce_identity(tenant_id, object_id)
        collection = await self._get_collection()
        result = await collection.delete_one(
            {"tenant_id": tenant_id, "object_id": object_id, "role": role}
        )
        return getattr(result, "deleted_count", 0) > 0

    async def count_active_for_role(
        self,
        role: str,
        *,
        now: datetime | None = None,
    ) -> int:
        """Count unexpired bindings for a role (last-admin guard input)."""
        current = now or _utcnow()
        collection = await self._get_collection()
        return await collection.count_documents(
            {
                "role": role,
                "$or": [{"expires_at": None}, {"expires_at": {"$gt": _iso(current)}}],
            }
        )
