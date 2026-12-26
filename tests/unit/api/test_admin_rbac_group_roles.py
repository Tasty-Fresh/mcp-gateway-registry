"""Regression: Local RBAC group_roles must be group -> roles, not a flat list."""

import pytest

from registry.api import admin_rbac_routes


@pytest.mark.asyncio
async def test_group_roles_are_returned_as_group_to_roles_map(monkeypatch):
    class FakeRepo:
        async def get_group_mappings(self, group: str):
            return {
                "group-a": ["gateway-consumer"],
                "group-b": ["gateway-consumer-n8n"],
                "group-c": [],
            }[group]

    monkeypatch.setattr(admin_rbac_routes, "get_scope_repository", lambda: FakeRepo())

    result = await admin_rbac_routes._group_roles_by_group(
        ["group-a", "group-b", "group-c", ""]
    )

    assert result == {
        "group-a": ["gateway-consumer"],
        "group-b": ["gateway-consumer-n8n"],
    }
    # The UI calls roles.join(); every value must be a list, never a string.
    assert all(isinstance(roles, list) for roles in result.values())
