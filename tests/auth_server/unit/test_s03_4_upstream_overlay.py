"""S03.4 overlay regressions on the upstream 1.41 base."""

import auth_server.server as server


def test_admin_stamp_from_registry_admins():
    result = {"groups": []}
    assert server._apply_admin_stamp(result, ["registry-admins"]) is True
    assert result["is_admin"] is True


def test_consumer_is_not_admin():
    result = {"groups": []}
    assert server._apply_admin_stamp(result, ["gateway-viewer"]) is False


def test_admin_group_configured_by_env(monkeypatch):
    monkeypatch.setenv("ENTRA_GROUP_ADMIN_ID", "configured-group-id")
    result = {"groups": ["configured-group-id"]}
    assert server._apply_admin_stamp(result, []) is True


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
