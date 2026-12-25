"""S03.4 Basic egress overlay: validation, backend binding, encoded header."""

import base64
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from registry.api import egress_auth_routes as routes


class _Store:
    def __init__(self, token):
        self._token = token

    async def get_token(self, *args, **kwargs):
        return self._token


def test_basic_username_validation():
    assert routes._validated_basic_username(" svc ") == "svc"
    with pytest.raises(HTTPException):
        routes._validated_basic_username("")
    with pytest.raises(HTTPException):
        routes._validated_basic_username("a:b")


@pytest.mark.asyncio
async def test_basic_vend_encodes_and_binds(monkeypatch):
    token = SimpleNamespace(access_token="p", bound_upstreams=["http://svc/mcp"])
    monkeypatch.setattr(routes, "get_secret_store", lambda: _Store(token))
    out = await routes._vend_basic_credential(
        {"egress_basic": {"username": "u"}}, "/x", "http://svc/mcp"
    )
    expected = "Basic " + base64.b64encode(b"u:p").decode()
    assert out.basic_header_name == "Authorization"
    assert out.basic_value == expected


@pytest.mark.asyncio
async def test_basic_vend_rejects_unbound_upstream(monkeypatch):
    token = SimpleNamespace(access_token="p", bound_upstreams=["http://other/mcp"])
    monkeypatch.setattr(routes, "get_secret_store", lambda: _Store(token))
    with pytest.raises(HTTPException) as exc:
        await routes._vend_basic_credential(
            {"egress_basic": {"username": "u"}}, "/x", "http://svc/mcp"
        )
    assert exc.value.status_code == 403
