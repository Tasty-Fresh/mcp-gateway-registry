"""Unit tests for _attach_registry_ui_token, the registry /api/ hop token mint.

- It mints only when nginx force-set the marker secret alongside
  X-Registry-Api-Auth, so a direct auth-server caller gets no token.
- A session-backed caller's token carries no groups (the registry resolves
  them from the session store); a bearer caller's token carries them all
  (issue #1939).
- Both carry ``scopes``/``scopes_resolved: true`` so the registry uses the
  /validate-resolved effective scopes (group scopes + local bindings) rather
  than re-deriving them from groups (S03.5 catalogue-authz fix).
- A group set too large for nginx's /validate header buffer fails /validate
  with a 500 instead of minting.
- A /validate response whose headers would overflow that buffer is refused.
"""

import os
from unittest.mock import patch

import jwt as pyjwt
import pytest

os.environ.setdefault("SECRET_KEY", "test-secret-key-that-is-definitely-long-enough-32b")

from auth_server.server import (  # noqa: E402
    _attach_registry_ui_token,
    _enforce_validate_header_budget,
    settings,
)

pytestmark = pytest.mark.unit

_SECRET = "test-secret-key-that-is-definitely-long-enough-32b"
_GROUPS = ["team-a", "finance-visibility-only"]
# 1,000 GUID-sized groups mint a token of about 53 KB, over the 40 KiB limit.
_OVERSIZED_GROUPS = [f"00000000-0000-4000-8000-{i:012d}" for i in range(1000)]


class _Req:
    def __init__(self, headers):
        self.headers = headers


class _Resp:
    def __init__(self):
        self.headers = {}


def _attach(
    headers: dict[str, str],
    session_id: str = "",
    groups: list[str] = _GROUPS,
    scopes: list[str] | None = None,
    tenant_id: str = "",
    object_id: str = "",
) -> _Resp:
    resp = _Resp()
    with patch.dict(os.environ, {"SECRET_KEY": _SECRET}, clear=False):
        _attach_registry_ui_token(
            _Req(headers),
            resp,
            subject="alice",
            session_id=session_id,
            groups=list(groups),
            auth_method="keycloak",
            client_id="cid",
            scopes=scopes,
            tenant_id=tenant_id,
            object_id=object_id,
        )
    return resp


def _nginx_headers() -> dict[str, str]:
    return {
        "X-Registry-Api-Auth": "1",
        "X-Validate-Source-Secret": settings.auth_server_nginx_marker_secret,
    }


def _claims(resp: _Resp) -> dict:
    token = resp.headers["X-Internal-Token-Registry"]
    return pyjwt.decode(token, options={"verify_signature": False})


@pytest.mark.parametrize("marker", [None, "wrong-marker-secret"])
def test_no_mint_when_nginx_marker_missing_or_mismatched(marker):
    headers = {"X-Registry-Api-Auth": "1"}
    if marker is not None:
        headers["X-Validate-Source-Secret"] = marker

    resp = _attach(headers)

    assert "X-Internal-Token-Registry" not in resp.headers


def test_bearer_caller_token_carries_all_groups():
    resp = _attach(_nginx_headers())

    claims = _claims(resp)
    assert claims["groups"] == _GROUPS
    # No resolved scopes supplied -> empty effective set, still marked resolved so
    # the registry does not re-derive from groups for a current token.
    assert claims["scopes"] == []
    assert claims["scopes_resolved"] is True


def test_bearer_caller_token_carries_resolved_effective_scopes():
    """The token binds the /validate-resolved scopes (incl. local bindings)."""
    resp = _attach(
        _nginx_headers(),
        groups=["n8n-runtime"],
        scopes=["gateway-consumer-n8n"],
    )

    claims = _claims(resp)
    assert claims["scopes"] == ["gateway-consumer-n8n"]
    assert claims["scopes_resolved"] is True
    assert claims["groups"] == ["n8n-runtime"]


def test_session_caller_token_stays_small_whatever_the_group_count():
    resp = _attach(_nginx_headers(), session_id="sess-123", groups=_OVERSIZED_GROUPS)

    claims = _claims(resp)
    assert (claims["session_id"], claims["groups"]) == ("sess-123", [])
    assert claims["scopes_resolved"] is True
    assert len(resp.headers["X-Internal-Token-Registry"]) < 1024


def test_session_caller_token_carries_resolved_scopes_without_groups():
    """Session tokens omit groups but still carry the resolved effective scopes,
    which /validate computed from the session groups plus active bindings."""
    resp = _attach(
        _nginx_headers(),
        session_id="sess-123",
        groups=_OVERSIZED_GROUPS,
        scopes=["gateway-consumer-n8n"],
    )

    claims = _claims(resp)
    assert claims["groups"] == []
    assert claims["scopes"] == ["gateway-consumer-n8n"]
    assert claims["scopes_resolved"] is True
    assert len(resp.headers["X-Internal-Token-Registry"]) < 1024


def test_oversized_bearer_groups_fail_validate_with_500():
    """A token too large for nginx's buffer is a server-side limit, so /validate
    answers 500 instead of omitting the token (which the registry reports as 401)."""
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        _attach(_nginx_headers(), groups=_OVERSIZED_GROUPS)

    assert exc_info.value.status_code == 500


def test_validate_response_over_the_header_budget_is_refused():
    from fastapi.responses import JSONResponse

    response = JSONResponse({"valid": True})
    response.headers["X-Scopes"] = "s" * (40 * 1024)
    response.headers["X-Internal-Token"] = "t" * (30 * 1024)

    result = _enforce_validate_header_budget(response, "alice")

    assert (result.status_code, "X-Scopes" in result.headers) == (500, False)


def test_validate_response_within_the_header_budget_is_returned_unchanged():
    from fastapi.responses import JSONResponse

    response = JSONResponse({"valid": True})
    response.headers["X-Scopes"] = "s" * (40 * 1024)

    assert _enforce_validate_header_budget(response, "alice") is response


def test_caller_token_carries_canonical_entra_identity_when_known():
    """Admin UI /api/me needs tid/oid in the verified context, not only groups."""
    resp = _attach(
        _nginx_headers(),
        tenant_id="d0e9ddd1-c4ca-4338-bee4-c0467781cc3b",
        object_id="324fe117-4aeb-4b0a-ac63-aba9fa2fbd45",
    )

    claims = _claims(resp)
    assert claims["tid"] == "d0e9ddd1-c4ca-4338-bee4-c0467781cc3b"
    assert claims["oid"] == "324fe117-4aeb-4b0a-ac63-aba9fa2fbd45"
