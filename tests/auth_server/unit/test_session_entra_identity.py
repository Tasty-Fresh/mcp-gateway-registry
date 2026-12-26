"""Regression: cookie sessions must expose canonical Entra tid/oid to the API."""

from unittest.mock import patch

import jwt as pyjwt
import pytest

from registry.auth import dependencies


@pytest.mark.asyncio
async def test_enhanced_auth_reads_tid_oid_from_verified_session_id_token(monkeypatch):
    id_token = pyjwt.encode(
        {
            "tid": "d0e9ddd1-c4ca-4338-bee4-c0467781cc3b",
            "oid": "324fe117-4aeb-4b0a-ac63-aba9fa2fbd45",
        },
        "not-used-for-session-store-claims",
        algorithm="HS256",
    )
    captured = {}

    async def fake_resolve(*args, **kwargs):
        captured.update(kwargs)
        return {"username": kwargs["username"], "tid": kwargs["tenant_id"], "oid": kwargs["object_id"]}

    async def fake_session(_session):
        return {
            "username": "JabbarB",
            "groups": [],
            "auth_method": "oauth2",
            "provider": "entra",
            "id_token": id_token,
            "email": "JabbarB@tastyfresh.com.au",
        }

    monkeypatch.setattr(dependencies, "get_user_session_data", fake_session)
    monkeypatch.setattr(dependencies, "_resolve_context_from_groups", fake_resolve)
    monkeypatch.setattr(dependencies, "session_vault_user_id", lambda _data: "")

    request = type("Req", (), {"state": type("State", (), {})()})()
    context = await dependencies.enhanced_auth(request, "cookie")

    assert captured["tenant_id"] == "d0e9ddd1-c4ca-4338-bee4-c0467781cc3b"
    assert captured["object_id"] == "324fe117-4aeb-4b0a-ac63-aba9fa2fbd45"
    assert context["tid"] == captured["tenant_id"]
    assert context["oid"] == captured["object_id"]
