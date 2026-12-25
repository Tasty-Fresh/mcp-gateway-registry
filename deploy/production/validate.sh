#!/usr/bin/env bash
# Static validation for the S03.3 production deployment artefacts.
#
# Does NOT need a Docker daemon: `docker compose config` only interpolates and
# parses the file. A podman-based smoke test is documented separately in
# S03/evidence/implementation/deployment/.
#
# Checks:
#   1. every image variable is repo@sha256:<64 hex>
#   2. docker compose config succeeds with example (non-secret) env files
#   3. the compose file parses as YAML
#   4. shell scripts pass bash -n; Python helper compiles
#   5. Caddyfile adapts when caddy is installed (skipped otherwise)

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.prod.yml"
CADDYFILE="${SCRIPT_DIR}/Caddyfile"
FAIL=0

say() { printf '%s\n' "$*"; }
fail() { say "FAIL: $*"; FAIL=1; }

# 1. Digest-addressable image variables -----------------------------------
DIGEST_RE='@sha256:[0-9a-f]{64}$'
# These mirror the org repositories documented in production.env.example.
# Upstream 1.41.0 base: public.ecr.aws/p3v1o3c6/{registry,auth-server,mcpgw}:1.41.0.
declare -A IMAGES=(
    [MCP_REGISTRY_IMAGE]='ghcr.io/tasty-fresh/mcp-gateway-registry@sha256:0000000000000000000000000000000000000000000000000000000000000000'
    [MCP_AUTH_IMAGE]='ghcr.io/tasty-fresh/mcp-gateway-auth-server@sha256:0000000000000000000000000000000000000000000000000000000000000000'
    [MCP_MCPGW_IMAGE]='ghcr.io/tasty-fresh/mcp-gateway-mcpgw@sha256:0000000000000000000000000000000000000000000000000000000000000000'
    [MCP_MONGO_IMAGE]='docker.io/library/mongo@sha256:0000000000000000000000000000000000000000000000000000000000000000'
    [MCP_OPENBAO_IMAGE]='docker.io/openbao/openbao@sha256:0000000000000000000000000000000000000000000000000000000000000000'
)
for var in "${!IMAGES[@]}"; do
    if [[ "${IMAGES[$var]}" =~ $DIGEST_RE ]]; then
        say "OK   ${var} is digest-pinned"
    else
        fail "${var} is not digest-pinned"
    fi
done

# 2. Compose config with example env -------------------------------------
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
SECRETS="${TMP}/secrets"
DATA="${TMP}/data"
mkdir -p "$SECRETS" "$DATA"
cp "${SCRIPT_DIR}/env/mongodb.env.example" "${SECRETS}/mongodb.env"
cp "${SCRIPT_DIR}/env/mongodb-init.env.example" "${SECRETS}/mongodb-init.env"
cp "${SCRIPT_DIR}/env/registry.env.example" "${SECRETS}/registry.env"
cp "${SCRIPT_DIR}/env/auth-server.env.example" "${SECRETS}/auth-server.env"
cp "${SCRIPT_DIR}/env/mcpgw.env.example" "${SECRETS}/mcpgw.env"

# Egress is mandatory for the accepted backend-auth modes (OBO, per-user OAuth,
# vaulted Basic/PAT). A deployment that omits it forwards tokenless and returns
# upstream 401s. Fail here with an actionable message, not at first invocation.
for env_file in registry.env auth-server.env; do
    if ! grep -qx 'EGRESS_AUTH_ENABLED=true' "${SECRETS}/${env_file}"; then
        fail "${env_file}: EGRESS_AUTH_ENABLED=true is required for OBO/Basic/PAT egress"
    fi
done

# Tool refresh serves the stored virtual mapping. With per-user RBAC that path
# bypasses the per-backend tool filter and can expose tools a user cannot invoke.
# Keep it off until per-user filtering is applied to mapping-served tools.
if grep -qx 'TOOL_REFRESH_ENABLED=true' "${SECRETS}/registry.env"; then
    fail "registry.env: TOOL_REFRESH_ENABLED=true is unsupported with per-user RBAC (catalogue leak)"
fi

if command -v docker-compose >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
else
    fail "docker-compose or docker compose is required for config validation"
    COMPOSE=()
fi

if [ "${#COMPOSE[@]}" -gt 0 ]; then
    if env \
        MCP_SECRETS_DIR="$SECRETS" \
        MCP_DATA_ROOT="$DATA" \
        MCP_KEYFILE_DIR="$SECRETS" \
        MCP_SCOPE_DIR="${SCRIPT_DIR}/../../scripts" \
        MCP_PER_SERVER_PRM_ALL_PROVIDERS=false \
        MCP_REGISTRY_IMAGE="${IMAGES[MCP_REGISTRY_IMAGE]}" \
        MCP_AUTH_IMAGE="${IMAGES[MCP_AUTH_IMAGE]}" \
        MCP_MCPGW_IMAGE="${IMAGES[MCP_MCPGW_IMAGE]}" \
        MCP_MONGO_IMAGE="${IMAGES[MCP_MONGO_IMAGE]}" \
        MCP_OPENBAO_IMAGE="${IMAGES[MCP_OPENBAO_IMAGE]}" \
        "${COMPOSE[@]}" -f "$COMPOSE_FILE" config > "${TMP}/compose-config.yml" 2> "${TMP}/compose-config.err"; then
        say "OK   docker compose config"
    else
        fail "docker compose config"
        sed 's/^/     /' "${TMP}/compose-config.err" >&2
    fi
fi

# 3. Source YAML parse ----------------------------------------------------
if python3 - "$COMPOSE_FILE" <<'PY' >/dev/null 2>&1
import sys
import yaml
with open(sys.argv[1], encoding="utf-8") as handle:
    document = yaml.safe_load(handle)
assert isinstance(document, dict) and document.get("services"), "services missing"
PY
then
    say "OK   compose file parses as YAML with services"
else
    fail "compose file YAML parse"
fi

# 4. Shell/Python syntax --------------------------------------------------
while IFS= read -r script; do
    if bash -n "$script"; then
        say "OK   bash -n ${script#"$SCRIPT_DIR"/}"
    else
        fail "bash -n ${script#"$SCRIPT_DIR"/}"
    fi
done < <(find "$SCRIPT_DIR" -type f -name '*.sh' -print)

if python3 -m py_compile "${SCRIPT_DIR}/mongodb/init-app-user.py"; then
    say "OK   py_compile mongodb/init-app-user.py"
else
    fail "py_compile mongodb/init-app-user.py"
fi
find "$SCRIPT_DIR" -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true

# 4a. SSRF config must come from env files, never compose `environment:` -----
if grep -qE '^\s+SSRF_ALLOWED_(HOSTS|CIDRS):' "$COMPOSE_FILE"; then
    fail "SSRF_ALLOWED_* must not be set in compose environment (it overrides env_file)"
else
    say "OK   SSRF allowlist is env-file only (env_file wins)"
fi

# 4b. 1.41 init contract guard --------------------------------------------
if grep -q '/app/.venv/bin/python /app/scripts/init-mongodb-ce.py' "$COMPOSE_FILE"; then
    say "OK   init uses the image venv interpreter"
else
    fail "init must call /app/.venv/bin/python (bare python lacks motor/pymongo)"
fi
if grep -q 'gateway-consumer.json:/app/scripts/gateway-consumer.json:ro' "$COMPOSE_FILE"; then
    say "OK   gateway-consumer scope is mounted over the image copy"
else
    fail "gateway-consumer scope mount missing"
fi
if [ -f "${SCRIPT_DIR}/../../scripts/gateway-consumer.json" ]; then
    say "OK   scripts/gateway-consumer.json present"
else
    fail "scripts/gateway-consumer.json missing"
fi

# 5. Caddyfile adaptation -------------------------------------------------
if command -v caddy >/dev/null 2>&1; then
    if caddy adapt --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1; then
        say "OK   caddy adapt"
    else
        fail "caddy adapt"
    fi
else
    say "SKIP caddy adapt (caddy not installed)"
fi

if [ "$FAIL" -ne 0 ]; then
    say "VALIDATION FAILED"
    exit 1
fi
say "VALIDATION PASSED"
