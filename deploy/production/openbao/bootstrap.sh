#!/bin/sh
# OpenBao bootstrap for the MCP Gateway VM (S03.3).
#
# Run INSIDE the openbao container, because it needs the `bao` CLI and the
# read-only bootstrap mount:
#
#   docker compose ... exec -T openbao /openbao/bootstrap/bootstrap.sh
#
# Required environment:
#   BAO_TOKEN   root token from `bao operator init` (password manager custody)
# Optional:
#   BAO_ADDR              default http://127.0.0.1:8200
#   BAO_POLICY_FILE       default /openbao/bootstrap/policy-mcp-gateway.hcl
#   BAO_APPROLE_ROLE      default mcp-gateway
#   BAO_SECRET_ID         reuse an existing secret_id instead of issuing one
#
# Idempotent: enabling the mount/auth method, writing the policy and updating
# the role all converge. A new secret_id is issued only when BAO_SECRET_ID is
# unset; the old one remains valid until removed, which is how rotation works.
#
# The printed role_id/secret_id are credentials. Put them in Infisical
# prod:/services/mcp-gateway/ as OPENBAO_ROLE_ID / OPENBAO_SECRET_ID and do not
# commit or paste them into tickets.

set -eu

BAO_ADDR="${BAO_ADDR:-http://127.0.0.1:8200}"
export BAO_ADDR

if [ -z "${BAO_TOKEN:-}" ]; then
    echo "BAO_TOKEN is required (root token, bootstrap only)" >&2
    exit 1
fi

POLICY_FILE="${BAO_POLICY_FILE:-/openbao/bootstrap/policy-mcp-gateway.hcl}"
POLICY_NAME="${BAO_POLICY_NAME:-mcp-gateway-egress}"
ROLE="${BAO_APPROLE_ROLE:-mcp-gateway}"

if [ ! -r "$POLICY_FILE" ]; then
    echo "Policy file not readable: $POLICY_FILE" >&2
    exit 1
fi

echo "Ensuring KV v2 mount at secret/ ..."
if ! bao secrets list 2>/dev/null | grep -q '^secret/'; then
    bao secrets enable -path=secret -version=2 kv
else
    echo "  secret/ already mounted"
fi

echo "Writing policy ${POLICY_NAME} ..."
bao policy write "$POLICY_NAME" "$POLICY_FILE" >/dev/null

echo "Ensuring AppRole auth method ..."
if ! bao auth list 2>/dev/null | grep -q '^approle/'; then
    bao auth enable approle
else
    echo "  approle/ already enabled"
fi

echo "Converging role ${ROLE} ..."
bao write "auth/approle/role/${ROLE}" \
    token_policies="$POLICY_NAME" \
    token_ttl=1h \
    token_max_ttl=24h \
    token_num_uses=0 \
    secret_id_ttl=0 \
    bind_secret_id=true \
    >/dev/null

ROLE_ID="$(bao read -field=role_id "auth/approle/role/${ROLE}/role-id")"
if [ -n "${BAO_SECRET_ID:-}" ]; then
    SECRET_ID="$BAO_SECRET_ID"
else
    SECRET_ID="$(bao write -f -field=secret_id "auth/approle/role/${ROLE}/secret-id")"
fi

if [ -z "$ROLE_ID" ] || [ -z "$SECRET_ID" ]; then
    echo "Failed to obtain role_id/secret_id" >&2
    exit 1
fi

echo "Verifying AppRole login and least-privilege policy ..."
LOGIN_TOKEN="$(bao write -field=token auth/approle/login \
    role_id="$ROLE_ID" secret_id="$SECRET_ID")"
if [ -z "$LOGIN_TOKEN" ]; then
    echo "AppRole login returned no token" >&2
    exit 1
fi

PROBE="secret/mcp/_bootstrap-probe"
BAO_TOKEN="$LOGIN_TOKEN" bao kv put "$PROBE" ok=1 >/dev/null
BAO_TOKEN="$LOGIN_TOKEN" bao kv get "$PROBE" >/dev/null
BAO_TOKEN="$LOGIN_TOKEN" bao kv delete "$PROBE" >/dev/null

# A path outside mcp/ must be denied. If this succeeds the policy is wrong.
if BAO_TOKEN="$LOGIN_TOKEN" bao kv get secret/not-allowed >/dev/null 2>&1; then
    echo "SECURITY: AppRole token can read secret/not-allowed; policy is too broad" >&2
    exit 1
fi

echo "AppRole verified: CRUD allowed under secret/mcp/, denied elsewhere."
echo
echo "Store these in Infisical prod:/services/mcp-gateway/ (never in Git):"
echo "OPENBAO_ROLE_ID=${ROLE_ID}"
echo "OPENBAO_SECRET_ID=${SECRET_ID}"
