"""Focused regressions for S03.4 integration fixes."""

from types import SimpleNamespace

import auth_server.server as server


def _request(headers):
    return SimpleNamespace(headers=headers)


def test_nginx_origin_gets_no_bare_challenge():
    headers = server._validate_challenge_headers(
        _request({"X-Validate-Source-Secret": "marker"})
    )
    assert "WWW-Authenticate" not in headers
    assert headers["Connection"] == "close"


def test_direct_validate_still_gets_bearer_challenge():
    headers = server._validate_challenge_headers(_request({}))
    assert headers["WWW-Authenticate"] == "Bearer"


def test_admin_stamp_from_resolved_role():
    result = {"groups": ["other"]}
    assert server._apply_admin_stamp(result, ["registry-admins"]) is True
    assert result["is_admin"] is True


def test_admin_stamp_from_group_marker():
    result = {"groups": ["2731402f-0825-40ee-87b1-37803c3b9293"]}
    # Group UUIDs are not markers by themselves; the resolved role is.
    assert server._apply_admin_stamp(result, []) is False


def test_consumer_is_not_stamped_admin():
    result = {"groups": []}
    assert server._apply_admin_stamp(result, ["gateway-viewer"]) is False


def test_token_metadata_disabled_by_default(monkeypatch):
    monkeypatch.delenv("TOKEN_METADATA_CAPTURE_ENABLED", raising=False)
    assert server._token_metadata_claims({"data": {"iat": 1, "exp": 2}}) == {}


def test_token_metadata_captures_only_non_secret_fields(monkeypatch):
    monkeypatch.setenv("TOKEN_METADATA_CAPTURE_ENABLED", "true")
    out = server._token_metadata_claims(
        {"data": {"iat": 100, "exp": 160, "xms_cc": ["cp1"]}}
    )
    assert out["token_iat"] == 100
    assert out["token_exp"] == 160
    assert out["token_lifetime_seconds"] == 60
    assert out["cae_capable"] is True
    assert "token" not in str(out).lower().replace("token_", "")
