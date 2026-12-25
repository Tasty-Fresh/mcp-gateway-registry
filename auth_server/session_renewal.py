"""Sliding renewal bounds and refresh decisions for the admin web session.

This module owns the *policy* for the gateway's own browser login (the admin
session). It deliberately does not touch the MCP data plane: MCP clients hold
their own tokens and the gateway never mints consumer tokens or acts as a
broker.

The Entra refresh token obtained by the admin login is stored encrypted in the
same server-side session document as the id_token (see ``session_store``). On a
successful refresh the rotated refresh token and the new id_token replace the
stored values; the access token itself is never persisted.

Bounds:

- ``absolute_max_age_seconds`` is a hard cap from login and is never extended.
- ``inactivity_timeout_seconds`` (0 = disabled) expires a session that has not
  been touched within the window. Activity moves ``last_activity_at`` forward,
  which is the "sliding" part; it cannot move past the absolute cap.
- ``refresh_interval_seconds`` throttles refresh attempts so a request does not
  trigger an Entra round-trip until the current credential is old enough.

Wiring the refresh call into a per-request path is intentionally deferred; the
storage and policy seam is implemented here so the request wiring is a small,
isolated change once the admin-session behaviour is approved. No access-token
lifetime is extended by this module.
"""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Mapping

logger = logging.getLogger(__name__)

DEFAULT_ABSOLUTE_MAX_AGE_SECONDS: int = 8 * 60 * 60
DEFAULT_INACTIVITY_TIMEOUT_SECONDS: int = 0
DEFAULT_REFRESH_INTERVAL_SECONDS: int = 45 * 60


def _as_int(value: Any, default: int) -> int:
    """Parse an integer configuration value, falling back on a bad value."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_bool(value: Any, default: bool) -> bool:
    """Parse a boolean configuration value, accepting common string forms."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("1", "true", "yes", "on"):
            return True
        if normalized in ("0", "false", "no", "off"):
            return False
    if value is None:
        return default
    return bool(value)


def _as_utc(value: Any) -> datetime | None:
    """Return an aware UTC datetime for a stored value, or None.

    DocumentDB can return naive datetimes; treat those as UTC (matching the
    existing session store).
    """
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


@dataclass(frozen=True)
class SessionRenewalPolicy:
    """Bounds and thresholds for admin web-session renewal."""

    absolute_max_age_seconds: int = DEFAULT_ABSOLUTE_MAX_AGE_SECONDS
    inactivity_timeout_seconds: int = DEFAULT_INACTIVITY_TIMEOUT_SECONDS
    refresh_interval_seconds: int = DEFAULT_REFRESH_INTERVAL_SECONDS
    enabled: bool = True

    @classmethod
    def from_mapping(cls, session_config: Mapping[str, Any] | None) -> "SessionRenewalPolicy":
        """Build a policy from the ``session:`` block of the OAuth config.

        Unknown/missing keys fall back to safe defaults. The absolute bound
        reuses the existing ``max_age_seconds`` setting so enabling renewal does
        not silently lengthen the session.
        """
        config = session_config or {}
        return cls(
            absolute_max_age_seconds=max(
                1,
                _as_int(
                    config.get("max_age_seconds"),
                    DEFAULT_ABSOLUTE_MAX_AGE_SECONDS,
                ),
            ),
            inactivity_timeout_seconds=max(
                0,
                _as_int(
                    config.get("inactivity_timeout_seconds"),
                    DEFAULT_INACTIVITY_TIMEOUT_SECONDS,
                ),
            ),
            refresh_interval_seconds=max(
                0,
                _as_int(
                    config.get("refresh_interval_seconds"),
                    DEFAULT_REFRESH_INTERVAL_SECONDS,
                ),
            ),
            enabled=_as_bool(config.get("sliding_renewal_enabled"), True),
        )

    def absolute_expiry(self, created_at: datetime | None) -> datetime | None:
        """Return the hard expiry derived from ``created_at`` (never extended)."""
        created = _as_utc(created_at)
        if created is None:
            return None
        return created + timedelta(seconds=self.absolute_max_age_seconds)

    def inactivity_expiry(self, last_activity_at: datetime | None) -> datetime | None:
        """Return the inactivity deadline, or None when the bound is disabled."""
        if self.inactivity_timeout_seconds <= 0:
            return None
        last_seen = _as_utc(last_activity_at)
        if last_seen is None:
            return None
        return last_seen + timedelta(seconds=self.inactivity_timeout_seconds)

    def is_expired(self, record: Mapping[str, Any], now: datetime | None = None) -> bool:
        """Whether a session record is past its absolute or inactivity bound."""
        current = _as_utc(now) or datetime.now(UTC)

        absolute = _as_utc(record.get("expires_at")) or self.absolute_expiry(
            record.get("created_at")
        )
        if absolute is not None and absolute <= current:
            return True

        # Honour the timeout stored on the record when present; a policy change
        # does not retroactively apply to sessions created under an older one.
        timeout_seconds = self.inactivity_timeout_seconds
        if isinstance(record.get("inactivity_timeout_seconds"), (int, float)):
            timeout_seconds = int(record["inactivity_timeout_seconds"])
        if timeout_seconds > 0:
            last_seen = _as_utc(record.get("last_activity_at"))
            if last_seen is not None and last_seen + timedelta(seconds=timeout_seconds) <= current:
                return True

        return False

    def is_due_for_refresh(
        self,
        record: Mapping[str, Any],
        now: datetime | None = None,
    ) -> bool:
        """Whether the stored refresh token should be exercised now.

        Returns False when renewal is disabled, no refresh token is stored, or
        the last refresh is still inside ``refresh_interval_seconds``.
        """
        if not self.enabled:
            return False
        if not record.get("refresh_token_encrypted"):
            return False

        current = _as_utc(now) or datetime.now(UTC)
        last_refresh = _as_utc(record.get("token_refreshed_at")) or _as_utc(
            record.get("created_at")
        )
        if last_refresh is None:
            return True
        elapsed = (current - last_refresh).total_seconds()
        return elapsed >= self.refresh_interval_seconds


def build_renewed_fields(
    token_response: Mapping[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build the ``$set`` fields for a successful refresh.

    Entra rotates the refresh token on every use. The new token replaces the
    stored one; if the response omits one, the previous token is retained (it is
    still the valid current token). The access token is never persisted.

    Args:
        token_response: The provider's refresh response.
        now: Clock override for tests.

    Returns:
        Fields to ``$set`` on the session document. ``expires_at`` is
        deliberately absent: the absolute bound is never extended.

    Raises:
        ValueError: If the refresh response carries no new id_token/refresh token
            to persist (defensive; callers treat as a failed renewal).
    """
    from registry.auth.session_crypto import encrypt_id_token, encrypt_refresh_token

    current = _as_utc(now) or datetime.now(UTC)
    fields: dict[str, Any] = {
        "last_activity_at": current,
        "token_refreshed_at": current,
    }

    id_token = token_response.get("id_token")
    if id_token:
        fields["id_token_encrypted"] = encrypt_id_token(str(id_token))

    refresh_token = token_response.get("refresh_token")
    if refresh_token:
        fields["refresh_token_encrypted"] = encrypt_refresh_token(str(refresh_token))

    if "id_token_encrypted" not in fields and "refresh_token_encrypted" not in fields:
        raise ValueError("Refresh response contained no renew-able credential")

    return fields
