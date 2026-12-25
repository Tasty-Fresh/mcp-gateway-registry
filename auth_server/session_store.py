"""Server-side OAuth session store.

The browser cookie holds only an opaque, signed `session_id`. The full session
record (username, groups, optional id_token) lives in MongoDB/DocumentDB so it
cannot blow the 4 KB browser cookie limit when an external IdP returns a large
groups claim.

Sensitivity model:
    - Username, email, name, groups, provider, auth_method are stored as-is.
      They were already client-visible in the previous signed-cookie payload.
    - `id_token` is the only true bearer credential and is encrypted with
      AES-GCM using a key derived from `SECRET_KEY` via HKDF. Rotating
      `SECRET_KEY` invalidates stored id_tokens — the same blast radius as
      cookie rotation today.

Failure semantics:
    - `resolve_session` returns None on any read failure (network blip, replica
      lag, missing document). Callers must treat None as 401. We never raise
      500 from a transient store failure; the client retries.
"""

import asyncio
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from motor.motor_asyncio import AsyncIOMotorCollection
from pymongo import ASCENDING, ReadPreference, WriteConcern

from session_renewal import (
    SessionRenewalPolicy,
    build_renewed_fields,
)
from registry.auth.session_crypto import (
    decrypt_id_token,
    decrypt_refresh_token,
    encrypt_id_token,
    encrypt_refresh_token,
)

logger = logging.getLogger(__name__)

COLLECTION_BASE_NAME: str = "oauth_sessions"
SESSION_ID_BYTES: int = 32

_collection: AsyncIOMotorCollection | None = None
_indexes_created: bool = False


async def _get_collection() -> AsyncIOMotorCollection:
    """Get the oauth_sessions collection, creating indexes on first access.

    Configures w:majority writes and primaryPreferred reads to mitigate the
    multi-replica read-after-write window: the cookie is set on the client
    after the write returns, so subsequent reads must see the document.

    The underlying connection comes from the registry's shared MongoDB
    client. w:majority and primaryPreferred are no-ops on a standalone
    single-node MongoDB but are required on multi-node clusters.
    """
    global _collection, _indexes_created

    if _collection is not None:
        return _collection

    # Reuse the registry's namespaced collection naming so this collection
    # follows the same `<base>_<namespace>` convention as the rest of the
    # registry's MongoDB collections (multi-tenant deployments rely on this).
    from mongodb_groups_enrichment import _get_mongodb

    try:
        from registry.repositories.documentdb.client import get_collection_name

        collection_name = get_collection_name(COLLECTION_BASE_NAME)
    except Exception:
        # If the registry module is not importable from the auth_server's
        # process (unusual — we already share its DocumentDB client), fall
        # back to the unnamespaced base name. This matches the behavior of
        # other auth-server-side reads of registry collections.
        collection_name = COLLECTION_BASE_NAME

    db = await _get_mongodb()
    collection = db.get_collection(
        collection_name,
        write_concern=WriteConcern(w="majority"),
        read_preference=ReadPreference.PRIMARY_PREFERRED,
    )

    if not _indexes_created:
        try:
            await collection.create_index(
                [("session_id", ASCENDING)],
                unique=True,
                name="ux_session_id",
            )
            # TTL on a single date field. expireAfterSeconds=0 means "expire
            # documents at the time stored in the field" — supported by both
            # MongoDB and DocumentDB.
            await collection.create_index(
                [("expires_at", ASCENDING)],
                expireAfterSeconds=0,
                name="ttl_expires_at",
            )
            _indexes_created = True
            logger.info(f"Created indexes for {collection_name} collection")
        except Exception as e:
            logger.warning(f"Could not create indexes for {collection_name}: {e}")

    _collection = collection
    return _collection


def generate_session_id() -> str:
    """Generate a fresh opaque session identifier."""
    return secrets.token_hex(SESSION_ID_BYTES)


async def create_session(
    username: str,
    email: str | None,
    name: str | None,
    groups: list[str],
    provider: str,
    auth_method: str,
    max_age_seconds: int,
    egress_user: str,
    id_token: str | None = None,
    subject: str | None = None,
    entra_graph_groups_resolved: bool = False,
    refresh_token: str | None = None,
) -> str:
    """Persist a new session and return its opaque session_id.

    Args:
        username: Authenticated user identity (display / login id).
        email: Optional user email.
        name: Optional user display name.
        groups: External IdP groups (may be empty).
        provider: OAuth provider key (e.g. "keycloak", "entra").
        auth_method: Always "oauth2" today.
        max_age_seconds: Session lifetime — drives the TTL document field.
        egress_user: The session's per-user egress vault key, computed once at
            login: the account id, or for a provider allowed to log in without
            one, the namespaced username fallback key. Every reader of the
            session's key reads this field through
            ``registry.egress_auth.session_vault_user.session_vault_user_id``,
            so the auth server and the registry cannot key one session apart.
            ``""`` when the login owns no vault bucket.
        id_token: Optional OIDC id_token, encrypted at rest. Required for
            SSO logout via id_token_hint; only pass None when the IdP did
            not return one.
        subject: The account id (an OIDC ``sub``, or the provider's
            ``subject_claim``). Persisted for the audit identity and for a
            registry from an earlier release, which keys the vault on it; this
            release keys on ``egress_user``.
        entra_graph_groups_resolved: Whether Entra Graph confirmed membership at
            login, including an empty result. Prevents local fallback from
            replacing the verified result on later session-cookie requests.

    Returns:
        Opaque session_id to be embedded in the signed session cookie.
    """
    session_id = generate_session_id()
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=max_age_seconds)

    document: dict[str, Any] = {
        "session_id": session_id,
        "username": username,
        "email": email,
        "name": name,
        "groups": groups,
        "provider": provider,
        "auth_method": auth_method,
        "egress_user": egress_user,
        "created_at": now,
        "expires_at": expires_at,
    }
    if entra_graph_groups_resolved:
        document["entra_graph_groups_resolved"] = True
    if subject:
        document["subject"] = subject
    if id_token:
        document["id_token_encrypted"] = encrypt_id_token(id_token)
    # Admin web-session renewal: only the refresh token is stored (encrypted);
    # access tokens are never stored. Rotating SECRET_KEY invalidates it.
    if refresh_token:
        document["refresh_token_encrypted"] = encrypt_refresh_token(refresh_token)

    collection = await _get_collection()
    await collection.insert_one(document)
    logger.debug(f"Created session for user {username} (provider={provider})")
    return session_id


async def resolve_session(session_id: str) -> dict[str, Any] | None:
    """Look up a session by id, hydrating id_token if encrypted.

    Returns None on any failure (missing, expired, store unavailable). Callers
    must translate None into 401 and never propagate exceptions.
    """
    if not session_id:
        return None

    try:
        collection = await _get_collection()
        doc = await collection.find_one({"session_id": session_id})
    except Exception as e:
        logger.warning(f"Session store read failed: {e}")
        return None

    if not doc:
        return None

    expires_at = doc.get("expires_at")
    if expires_at is not None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= datetime.now(UTC):
            return None

    result: dict[str, Any] = {
        "session_id": doc["session_id"],
        "username": doc.get("username"),
        "email": doc.get("email"),
        "name": doc.get("name"),
        "groups": doc.get("groups", []),
        "provider": doc.get("provider"),
        "auth_method": doc.get("auth_method"),
        # The vault key computed at login. Read only through
        # session_vault_user_id; a session stored before the field existed
        # projects None here and owns no vault key.
        "egress_user": doc.get("egress_user"),
        # OIDC sub, when the callback persisted it.
        "subject": doc.get("subject"),
        "entra_graph_groups_resolved": doc.get("entra_graph_groups_resolved") is True,
    }

    encrypted = doc.get("id_token_encrypted")
    if encrypted:
        try:
            result["id_token"] = decrypt_id_token(encrypted)
        except Exception as e:
            logger.warning(f"Failed to decrypt id_token for session: {e}")

    encrypted_refresh = doc.get("refresh_token_encrypted")
    if encrypted_refresh:
        try:
            result["refresh_token"] = decrypt_refresh_token(encrypted_refresh)
        except Exception as e:
            logger.warning(f"Failed to decrypt refresh token for session: {e}")

    return result


async def renew_session(
    session_id: str,
    provider: Any,
    policy: SessionRenewalPolicy | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Refresh an admin session's Entra credentials within its bounds.

    Storage/decision seam for sliding renewal. This function is not yet wired
    into a per-request path; it is the isolated point a later change calls.

    The absolute bound is never extended. On success the rotated refresh token
    and any new id_token replace the stored values, and ``last_activity_at`` /
    ``token_refreshed_at`` move forward. The access token is never stored.

    Failure is non-destructive: a transient refresh error leaves the session and
    the existing refresh token in place so the caller can retry (or prompt once
    on ``invalid_grant``/``interaction_required``).

    Args:
        session_id: Opaque session id from the browser cookie.
        provider: An auth provider exposing ``refresh_token(refresh_token)``.
        policy: Renewal policy; safe defaults when omitted.
        now: Clock override for tests.

    Returns:
        ``{"renewed": bool, "reason": str}``. ``reason`` is a stable label for
        metrics/logging and never contains token material.
    """
    if not session_id:
        return {"renewed": False, "reason": "missing_session"}

    active_policy = policy or SessionRenewalPolicy()
    current = now or datetime.now(UTC)

    try:
        collection = await _get_collection()
        doc = await collection.find_one({"session_id": session_id})
    except Exception as e:
        logger.warning(f"Session renewal read failed: {e}")
        return {"renewed": False, "reason": "store_error"}

    if not doc:
        return {"renewed": False, "reason": "not_found"}

    if active_policy.is_expired(doc, current):
        return {"renewed": False, "reason": "expired"}

    if not active_policy.is_due_for_refresh(doc, current):
        return {"renewed": False, "reason": "not_due"}

    encrypted_refresh = doc.get("refresh_token_encrypted")
    if not encrypted_refresh:
        return {"renewed": False, "reason": "no_refresh_token"}

    try:
        refresh_token = decrypt_refresh_token(encrypted_refresh)
    except Exception as e:
        logger.warning(f"Failed to decrypt refresh token for renewal: {e}")
        return {"renewed": False, "reason": "credential_error"}

    try:
        # Entra's refresh_token uses blocking `requests`; keep it off the loop.
        token_response = await asyncio.to_thread(provider.refresh_token, refresh_token)
    except ValueError as e:
        message = str(e).lower()
        reason = (
            "interaction_required"
            if "interaction_required" in message or "invalid_grant" in message
            else "refresh_failed"
        )
        logger.warning(f"Session renewal refresh failed for stored session (reason={reason})")
        return {"renewed": False, "reason": reason}
    except Exception as e:
        logger.warning(f"Session renewal refresh error: {type(e).__name__}")
        return {"renewed": False, "reason": "refresh_error"}

    try:
        fields = build_renewed_fields(token_response, now=current)
    except ValueError as e:
        logger.warning(f"Session renewal produced no usable credential: {e}")
        return {"renewed": False, "reason": "empty_refresh"}

    try:
        await collection.update_one(
            {"session_id": session_id},
            {"$set": fields},
        )
    except Exception as e:
        logger.warning(f"Session renewal write failed: {e}")
        return {"renewed": False, "reason": "store_error"}

    logger.info("Renewed admin session credentials within the session bounds")
    return {"renewed": True, "reason": "refreshed"}




async def delete_session(session_id: str) -> bool:
    """Delete a session record. Returns True if the document existed.

    Logout calls this before clearing the cookie so a stolen cookie cannot be
    replayed against the still-valid server record.
    """
    if not session_id:
        return False
    try:
        collection = await _get_collection()
        result = await collection.delete_one({"session_id": session_id})
        return result.deleted_count > 0
    except Exception as e:
        logger.warning(f"Session store delete failed: {e}")
        return False
