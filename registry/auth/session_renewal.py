"""Admin (plane 2) cookie-session renewal wired into the registry request path.

MCP bearer requests never reach this module: they authenticate through the
gateway's bearer/`/validate` path. This module is called only from
``resolve_session_from_cookie``, i.e. human browser sessions that carry the
signed session cookie.

Design:

- The auth server stores the Entra refresh token encrypted in the session
  document. The registry decrypts it only for the renew call, then discards it.
- The absolute cap (``settings.session_max_age_seconds``) is never extended.
  Renewal only rotates the stored refresh token/id_token and moves
  ``last_activity_at``/``token_refreshed_at`` forward.
- Calls are throttled in-process (~5 minutes by default). The session document's
  ``token_refreshed_at`` is the cross-replica throttle, so replicas converge.
- ``invalid_grant``/``interaction_required`` deletes the session (clearing it)
  and returns None, which the dependency layer turns into the normal 401
  re-auth challenge. There is no retry loop.
- The opaque session cookie is unchanged, so it does not need to be re-set
  unless a future cookie format embeds state; no cookie is written here.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any

from auth_server.session_renewal import SessionRenewalPolicy, build_renewed_fields

from ..core.config import settings
from .session_crypto import decrypt_id_token, decrypt_refresh_token
from .session_store import _get_collection, delete_session

logger = logging.getLogger(__name__)

# Per-process throttle: session_id -> last attempt time. Bounded so a long-lived
# process cannot grow it without limit.
_LAST_ATTEMPT: dict[str, datetime] = {}
_MAX_TRACKED_SESSIONS = 2048


def _policy() -> SessionRenewalPolicy:
    """Build the renewal policy from registry settings."""
    return SessionRenewalPolicy(
        absolute_max_age_seconds=int(getattr(settings, "session_max_age_seconds", 28800)),
        inactivity_timeout_seconds=0,
        refresh_interval_seconds=int(
            getattr(settings, "session_renewal_interval_seconds", 300)
        ),
        enabled=bool(getattr(settings, "session_renewal_enabled", True)),
    )


def _throttled(session_id: str, now: datetime, interval_seconds: int) -> bool:
    """Whether this replica should skip the renew attempt for this session."""
    last = _LAST_ATTEMPT.get(session_id)
    if last is not None and (now - last).total_seconds() < interval_seconds:
        return True

    _LAST_ATTEMPT[session_id] = now
    if len(_LAST_ATTEMPT) > _MAX_TRACKED_SESSIONS:
        # Drop the oldest half rather than grow without bound.
        oldest = sorted(_LAST_ATTEMPT.items(), key=lambda item: item[1])
        for stale_id, _ in oldest[: len(oldest) // 2]:
            _LAST_ATTEMPT.pop(stale_id, None)
    return False


def _is_reauth_error(message: str) -> bool:
    """Whether a refresh error means the user must re-authenticate."""
    lowered = message.lower()
    return "invalid_grant" in lowered or "interaction_required" in lowered


def reset_throttle_for_tests() -> None:
    """Clear the in-process throttle (test helper)."""
    _LAST_ATTEMPT.clear()


async def maybe_renew_admin_session(
    session_id: str,
    session_data: dict[str, Any] | None,
    provider: Any | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Renew a cookie session's Entra credentials when due.

    Returns the (possibly updated) session record, or None when the session must
    be treated as unauthenticated (expired, deleted, or refresh requires a new
    interactive login).

    This is deliberately best-effort: a transient Entra/store failure leaves the
    current session usable and retries after the throttle window.
    """
    if not session_data or not session_data.get("has_refresh_token"):
        return session_data

    policy = _policy()
    if not policy.enabled:
        return session_data

    current = now or datetime.now(UTC)
    if _throttled(session_id, current, policy.refresh_interval_seconds):
        return session_data

    if provider is None:
        try:
            from auth_server.providers.factory import get_auth_provider

            provider = get_auth_provider()
        except Exception as e:
            logger.warning(f"Admin session renewal skipped: provider unavailable ({e})")
            return session_data

    try:
        collection = await _get_collection()
        doc = await collection.find_one({"session_id": session_id})
    except Exception as e:
        logger.warning(f"Admin session renewal read failed: {e}")
        return session_data

    if not doc:
        return None

    if policy.is_expired(doc, current):
        await delete_session(session_id)
        _LAST_ATTEMPT.pop(session_id, None)
        return None

    # Cross-replica throttle: another replica may already have rotated the
    # credential (token_refreshed_at is shared). The in-process throttle above
    # covers a single replica; this covers the fleet.
    if not policy.is_due_for_refresh(doc, current):
        return session_data

    encrypted_refresh = doc.get("refresh_token_encrypted")
    if not encrypted_refresh:
        return session_data

    try:
        refresh_token = decrypt_refresh_token(encrypted_refresh)
    except Exception as e:
        logger.warning(f"Admin session refresh token decrypt failed: {e}")
        return session_data

    try:
        token_response = await asyncio.to_thread(provider.refresh_token, refresh_token)
    except ValueError as e:
        if _is_reauth_error(str(e)):
            logger.info("Admin session requires re-authentication; clearing session")
            await delete_session(session_id)
            _LAST_ATTEMPT.pop(session_id, None)
            return None
        logger.warning("Admin session renewal refresh failed (transient)")
        return session_data
    except Exception as e:
        logger.warning(f"Admin session renewal refresh error: {type(e).__name__}")
        return session_data

    try:
        fields = build_renewed_fields(token_response, now=current)
    except ValueError as e:
        logger.warning(f"Admin session renewal produced no usable credential: {e}")
        return session_data

    try:
        await collection.update_one({"session_id": session_id}, {"$set": fields})
    except Exception as e:
        logger.warning(f"Admin session renewal write failed: {e}")
        return session_data

    # Keep the in-request record consistent for downstream logout/claims use.
    try:
        session_data["id_token"] = decrypt_id_token(fields["id_token_encrypted"])
    except Exception:
        pass
    session_data["has_refresh_token"] = True
    return session_data
