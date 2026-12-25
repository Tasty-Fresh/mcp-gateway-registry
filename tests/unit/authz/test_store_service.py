"""Repository and service tests for local RBAC.

These run entirely in memory: :class:`FakeCollection` implements the small
Mongo surface the repositories use, so the real query/update shapes are
exercised without a live datastore.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from registry.authz.policy import Identity, evaluate
from registry.authz.service import (
    ADMIN_ROLE,
    BASELINE_CONSUMER_ROLE,
    LastAdminError,
    RBACService,
)
from registry.authz.store import (
    GatewayUserRepository,
    RoleBindingRepository,
    USER_STATUS_ACTIVE,
    USER_STATUS_DISABLED,
)
from tests.unit.authz.fake_mongo import FakeCollection, FakeScopeRepository

pytestmark = pytest.mark.unit

TENANT = "tenant-1"
ALICE = "oid-alice"
BOB = "oid-bob"

SCOPES = {
    "gateway-consumer-freshguard-ops": [
        {
            "server": "/freshguard",
            "methods": ["initialize", "tools/list", "tools/call"],
            "tools": ["list_alerts", "get_alert"],
        }
    ],
    "gateway-consumer-logging": [
        {
            "server": "/logging",
            "methods": ["initialize", "tools/list", "tools/call"],
            "tools": ["query_logs"],
        }
    ],
    BASELINE_CONSUMER_ROLE: [
        {"server": "virtual/tasty", "methods": ["initialize", "tools/list", "tools/call"], "tools": ["*"]}
    ],
    ADMIN_ROLE: [{"server": "*", "methods": ["all"], "tools": ["all"]}],
}


def _service() -> tuple[RBACService, FakeScopeRepository]:
    users = FakeCollection()
    bindings = FakeCollection()
    scope_repo = FakeScopeRepository(SCOPES)
    service = RBACService(
        user_repo=GatewayUserRepository(users),
        binding_repo=RoleBindingRepository(bindings),
    )
    return service, scope_repo


def _patch_scopes(scope_repo: FakeScopeRepository):
    return patch("registry.authz.service.get_scope_repository", return_value=scope_repo)


def _patch_virtual():
    repo = AsyncMock()
    repo.list_all = AsyncMock(return_value=[])
    return patch("registry.repositories.factory.get_virtual_server_repository", return_value=repo)


class TestGatewayUserRepository:
    async def test_first_and_last_seen_are_tracked_without_reactivating(self):
        collection = FakeCollection()
        repo = GatewayUserRepository(collection)
        first = datetime(2026, 1, 1, tzinfo=UTC)

        await repo.upsert_seen(tenant_id=TENANT, object_id=ALICE, upn="alice@example.com", seen_at=first)
        record = await repo.get(TENANT, ALICE)
        assert record["status"] == USER_STATUS_ACTIVE
        assert record["first_seen_at"] == first.isoformat()

        await repo.set_status(
            tenant_id=TENANT,
            object_id=ALICE,
            status=USER_STATUS_DISABLED,
            reason="test",
            changed_by="admin",
        )
        await repo.upsert_seen(
            tenant_id=TENANT,
            object_id=ALICE,
            upn="alice@example.com",
            seen_at=first + timedelta(hours=1),
        )
        record = await repo.get(TENANT, ALICE)
        # A later login must not undo an operator's disable decision.
        assert record["status"] == USER_STATUS_DISABLED
        assert record["first_seen_at"] == first.isoformat()
        assert record["last_seen_at"] == (first + timedelta(hours=1)).isoformat()

    async def test_search_uses_local_index_not_graph(self):
        collection = FakeCollection()
        repo = GatewayUserRepository(collection)
        await repo.upsert_seen(tenant_id=TENANT, object_id=ALICE, upn="alice@example.com", display_name="Alice")
        await repo.upsert_seen(tenant_id=TENANT, object_id=BOB, upn="bob@example.com", display_name="Bob")

        users, total = await repo.list_users(search="alice")
        assert total == 1
        assert users[0]["object_id"] == ALICE


class TestRoleBindingRepository:
    async def test_assign_is_idempotent_and_remove_is_immediate(self):
        collection = FakeCollection()
        repo = RoleBindingRepository(collection)
        await repo.assign(
            tenant_id=TENANT,
            object_id=ALICE,
            role="r1",
            granted_by="admin",
        )
        await repo.assign(
            tenant_id=TENANT,
            object_id=ALICE,
            role="r1",
            granted_by="admin-2",
        )
        active = await repo.list_active_for_user(TENANT, ALICE)
        assert len(active) == 1
        assert active[0]["granted_by"] == "admin-2"

        assert await repo.remove(tenant_id=TENANT, object_id=ALICE, role="r1") is True
        assert await repo.list_active_for_user(TENANT, ALICE) == []
        assert await repo.remove(tenant_id=TENANT, object_id=ALICE, role="r1") is False

    async def test_expired_binding_is_ignored_at_resolution_time(self):
        collection = FakeCollection()
        repo = RoleBindingRepository(collection)
        now = datetime(2026, 1, 1, tzinfo=UTC)
        await repo.assign(
            tenant_id=TENANT,
            object_id=ALICE,
            role="r1",
            granted_by="admin",
            expires_at=now - timedelta(seconds=1),
        )
        assert await repo.list_active_for_user(TENANT, ALICE, now=now) == []


class TestRoleResolution:
    async def test_default_deny_when_no_group_roles_or_bindings(self):
        service, scope_repo = _service()
        with _patch_scopes(scope_repo):
            resolution = await service.resolve_roles(
                identity=Identity(TENANT, ALICE),
                group_roles=[],
            )
        assert resolution.roles == []
        assert resolution.denied is False

    async def test_binding_is_resolved_and_withdrawal_is_next_request(self):
        service, scope_repo = _service()
        identity = Identity(TENANT, ALICE)
        with _patch_scopes(scope_repo):
            await service.assign_role(
                tenant_id=TENANT,
                object_id=ALICE,
                role="gateway-consumer-freshguard-ops",
                granted_by="admin",
            )
            resolution = await service.resolve_roles(identity, [])
            assert "gateway-consumer-freshguard-ops" in resolution.roles
            assert resolution.sources["gateway-consumer-freshguard-ops"] == ["binding"]

            await service.remove_role(
                tenant_id=TENANT,
                object_id=ALICE,
                role="gateway-consumer-freshguard-ops",
            )
            resolution = await service.resolve_roles(identity, [])
            assert resolution.roles == []

    async def test_disabled_user_is_denied_before_roles_are_returned(self):
        service, scope_repo = _service()
        identity = Identity(TENANT, ALICE)
        with _patch_scopes(scope_repo):
            await service.record_user_seen(Identity(TENANT, ALICE), upn="alice@example.com")
            await service.assign_role(
                tenant_id=TENANT,
                object_id=ALICE,
                role="gateway-consumer-freshguard-ops",
                granted_by="admin",
            )
            await service.set_user_status(
                tenant_id=TENANT,
                object_id=ALICE,
                status=USER_STATUS_DISABLED,
                reason="compromised",
                changed_by="admin",
            )
            resolution = await service.resolve_roles(identity, ["gateway-consumer"])
        assert resolution.denied is True
        assert resolution.reason == "user_disabled"
        assert resolution.roles == []

    async def test_last_bound_admin_cannot_be_disabled(self):
        service, scope_repo = _service()
        with _patch_scopes(scope_repo):
            await service.record_user_seen(Identity(TENANT, ALICE), upn="alice@example.com")
            await service.record_user_seen(Identity(TENANT, BOB), upn="bob@example.com")
            await service.assign_role(
                tenant_id=TENANT,
                object_id=ALICE,
                role=ADMIN_ROLE,
                granted_by="admin",
            )
            with pytest.raises(LastAdminError):
                await service.set_user_status(
                    tenant_id=TENANT,
                    object_id=ALICE,
                    status=USER_STATUS_DISABLED,
                    reason="test",
                    changed_by="admin",
                )

            await service.assign_role(
                tenant_id=TENANT,
                object_id=BOB,
                role=ADMIN_ROLE,
                granted_by="admin",
            )
            updated = await service.set_user_status(
                tenant_id=TENANT,
                object_id=ALICE,
                status=USER_STATUS_DISABLED,
                reason="test",
                changed_by="admin",
            )
        assert updated["status"] == USER_STATUS_DISABLED


class TestEffectivePermissions:
    async def test_two_users_see_different_tools_and_view_matches_enforcement(self):
        service, scope_repo = _service()
        with _patch_scopes(scope_repo), _patch_virtual():
            await service.assign_role(
                tenant_id=TENANT,
                object_id=ALICE,
                role="gateway-consumer-freshguard-ops",
                granted_by="admin",
            )
            await service.assign_role(
                tenant_id=TENANT,
                object_id=BOB,
                role="gateway-consumer-logging",
                granted_by="admin",
            )
            alice = await service.effective_permissions(
                Identity(TENANT, ALICE)
            )
            bob = await service.effective_permissions(
                Identity(TENANT, BOB)
            )

        alice_servers = {entry["server"]: entry for entry in alice["servers"]}
        bob_servers = {entry["server"]: entry for entry in bob["servers"]}
        assert set(alice_servers) == {"freshguard"}
        assert set(bob_servers) == {"logging"}
        assert {tool["tool"] for tool in alice_servers["freshguard"]["tools"]} == {
            "list_alerts",
            "get_alert",
        }
        assert {tool["tool"] for tool in bob_servers["logging"]["tools"]} == {"query_logs"}

        # The view is built from the same policy used to enforce the call.
        alice_roles = [role["role"] for role in alice["roles"]]
        assert evaluate(SCOPES, alice_roles, "tools/call", "freshguard", "list_alerts").allowed
        assert not evaluate(SCOPES, alice_roles, "tools/call", "logging", "query_logs").allowed
        assert not evaluate(SCOPES, alice_roles, "tools/call", "freshguard", "delete_alert").allowed

    async def test_listing_cannot_widen_to_servers_outside_roles(self):
        service, scope_repo = _service()
        with _patch_scopes(scope_repo), _patch_virtual():
            await service.assign_role(
                tenant_id=TENANT,
                object_id=ALICE,
                role="gateway-consumer-freshguard-ops",
                granted_by="admin",
            )
            view = await service.effective_permissions(
                Identity(TENANT, ALICE)
            )
        assert {entry["server"] for entry in view["servers"]} == {"freshguard"}


class TestVirtualReachabilityProvisioning:
    async def test_provisioning_writes_the_literal_rule_once_and_grants_nothing(self):
        service, _ = _service()
        # Start without the reachability rule so provisioning performs the write.
        scope_repo = FakeScopeRepository({**SCOPES, BASELINE_CONSUMER_ROLE: []})
        with _patch_scopes(scope_repo):
            first = await service.provision_virtual_reachability(actor="admin")
            second = await service.provision_virtual_reachability(actor="admin")

        assert first["already_present"] is False
        assert second["already_present"] is True
        assert len(scope_repo.added) == 1
        _, role, methods, tools = scope_repo.added[0]
        assert role == BASELINE_CONSUMER_ROLE
        assert tools == ["*"]
        assert "tools/call" in methods

        # Reachability is not a grant: a caller with no role is still denied.
        assert not evaluate(scope_repo.documents, [], "tools/list", "virtual/tasty").allowed
