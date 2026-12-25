"""Unit tests for admin web-session renewal (storage/policy seam).

The Entra provider is mocked: these tests assert the renewal *logic* and the
encrypted storage behaviour, not live Entra interoperability. Wiring the refresh
call into a per-request path is explicitly deferred (see session_renewal.py).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from auth_server import session_store
from auth_server.session_renewal import (
    SessionRenewalPolicy,
    build_renewed_fields,
)
from registry.auth import session_crypto

pytestmark = [pytest.mark.unit, pytest.mark.auth]


@pytest.fixture(autouse=True)
def _crypto_env(monkeypatch):
    """Provide a deterministic SECRET_KEY and reset cipher singletons."""
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-for-session-renewal")
    monkeypatch.setattr(session_crypto, "_aesgcm", None)
    monkeypatch.setattr(session_store, "_collection", None)
    monkeypatch.setattr(session_store, "_indexes_created", False)


@pytest.fixture
def fake_collection(monkeypatch):
    """In-memory collection supporting the subset renew_session uses."""
    storage: dict[str, dict[str, Any]] = {}

    collection = MagicMock()

    async def find_one(query):
        return storage.get(query["session_id"])

    async def update_one(query, update):
        doc = storage.get(query["session_id"])
        if doc is None:
            return MagicMock(modified_count=0)
        doc.update(update.get("$set", {}))
        return MagicMock(modified_count=1)

    collection.find_one = AsyncMock(side_effect=find_one)
    collection.update_one = AsyncMock(side_effect=update_one)

    async def _fake_get_collection():
        return collection

    monkeypatch.setattr(session_store, "_get_collection", _fake_get_collection)
    return storage


def _doc(now: datetime, **overrides: Any) -> dict[str, Any]:
    doc = {
        "session_id": "sid-1",
        "created_at": now - timedelta(minutes=5),
        "expires_at": now + timedelta(hours=7),
        "last_activity_at": now - timedelta(minutes=5),
        "inactivity_timeout_seconds": 0,
        "refresh_token_encrypted": session_crypto.encrypt_refresh_token("old-rt"),
        "token_refreshed_at": now - timedelta(hours=1),
    }
    doc.update(overrides)
    return doc


class TestSessionRenewalPolicy:
    def test_defaults_reuse_absolute_max_age(self):
        policy = SessionRenewalPolicy.from_mapping(
            {"max_age_seconds": 28800, "inactivity_timeout_seconds": 600}
        )
        assert policy.absolute_max_age_seconds == 28800
        assert policy.inactivity_timeout_seconds == 600
        assert policy.enabled is True

    def test_absolute_expiry_never_moves(self):
        created = datetime(2026, 1, 1, tzinfo=UTC)
        policy = SessionRenewalPolicy(absolute_max_age_seconds=3600)
        assert policy.absolute_expiry(created) == created + timedelta(hours=1)

    def test_expired_on_absolute_bound(self):
        now = datetime.now(UTC)
        policy = SessionRenewalPolicy(absolute_max_age_seconds=60)
        record = {"created_at": now - timedelta(seconds=61)}
        assert policy.is_expired(record, now) is True

    def test_inactivity_bound_is_sliding_and_optional(self):
        now = datetime.now(UTC)
        policy = SessionRenewalPolicy(inactivity_timeout_seconds=600)
        idle = {"last_activity_at": now - timedelta(seconds=601)}
        active = {"last_activity_at": now - timedelta(seconds=60)}
        assert policy.is_expired(idle, now) is True
        assert policy.is_expired(active, now) is False
        # Disabled inactivity bound never expires on idleness alone.
        assert SessionRenewalPolicy(inactivity_timeout_seconds=0).is_expired(
            {"last_activity_at": now - timedelta(days=30)}, now
        ) is False

    def test_refresh_due_only_after_interval(self):
        now = datetime.now(UTC)
        policy = SessionRenewalPolicy(refresh_interval_seconds=2700)
        assert (
            policy.is_due_for_refresh({"refresh_token_encrypted": b"x", "token_refreshed_at": now - timedelta(minutes=10)}, now)
            is False
        )
        assert (
            policy.is_due_for_refresh({"refresh_token_encrypted": b"x", "token_refreshed_at": now - timedelta(minutes=46)}, now)
            is True
        )
        assert policy.is_due_for_refresh({}, now) is False
        assert (
            SessionRenewalPolicy(enabled=False).is_due_for_refresh(
                {"refresh_token_encrypted": b"x", "token_refreshed_at": now - timedelta(days=1)}, now
            )
            is False
        )


class TestBuildRenewedFields:
    def test_rotates_refresh_and_id_token(self, _crypto_env):
        now = datetime.now(UTC)
        fields = build_renewed_fields(
            {"id_token": "new-id", "refresh_token": "rotated-rt"}, now=now
        )

        assert "expires_at" not in fields  # absolute bound is never extended
        assert fields["last_activity_at"] == now
        assert (
            session_crypto.decrypt_id_token(fields["id_token_encrypted"]) == "new-id"
        )
        assert (
            session_crypto.decrypt_refresh_token(fields["refresh_token_encrypted"])
            == "rotated-rt"
        )

    def test_keeps_previous_refresh_when_response_omits_it(self, _crypto_env):
        fields = build_renewed_fields({"id_token": "new-id"})
        assert "refresh_token_encrypted" not in fields

    def test_raises_when_no_credential_returned(self, _crypto_env):
        with pytest.raises(ValueError):
            build_renewed_fields({"token_type": "Bearer"})


class TestRenewSession:
    async def test_renews_and_persists_rotated_credentials(self, fake_collection):
        now = datetime.now(UTC)
        fake_collection["sid-1"] = _doc(now)

        provider = MagicMock()
        provider.refresh_token.return_value = {
            "id_token": "fresh-id",
            "refresh_token": "fresh-rt",
        }

        result = await session_store.renew_session(
            "sid-1",
            provider,
            policy=SessionRenewalPolicy(refresh_interval_seconds=60),
            now=now,
        )

        assert result == {"renewed": True, "reason": "refreshed"}
        provider.refresh_token.assert_called_once_with("old-rt")
        stored = fake_collection["sid-1"]
        assert session_crypto.decrypt_id_token(stored["id_token_encrypted"]) == "fresh-id"
        assert (
            session_crypto.decrypt_refresh_token(stored["refresh_token_encrypted"])
            == "fresh-rt"
        )
        assert stored["expires_at"] == _doc(now)["expires_at"]

    async def test_expired_session_is_not_refreshed(self, fake_collection):
        now = datetime.now(UTC)
        fake_collection["sid-1"] = _doc(now, expires_at=now - timedelta(seconds=1))

        provider = MagicMock()
        result = await session_store.renew_session("sid-1", provider, now=now)

        assert result == {"renewed": False, "reason": "expired"}
        provider.refresh_token.assert_not_called()

    async def test_interaction_required_is_reported_without_discarding_session(
        self, fake_collection
    ):
        now = datetime.now(UTC)
        fake_collection["sid-1"] = _doc(now)

        provider = MagicMock()
        provider.refresh_token.side_effect = ValueError(
            "invalid_grant: AADSTS50076 interaction_required"
        )

        result = await session_store.renew_session(
            "sid-1",
            provider,
            policy=SessionRenewalPolicy(refresh_interval_seconds=0),
            now=now,
        )

        assert result == {"renewed": False, "reason": "interaction_required"}
        assert "sid-1" in fake_collection
