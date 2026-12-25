#!/bin/sh
# Host-side OpenBao unseal for the MCP Gateway VM (S03.3).
#
# The unseal key is NEVER mounted into a container. It lives in the company
# password manager and, for automation, in a root-only file read by this
# script. The script talks to the loopback-published API with curl so the host
# does not need the `bao` CLI.
#
# Install as /usr/local/lib/mcp-gateway/openbao-unseal.sh and run from the
# companion systemd unit after the compose unit starts OpenBao.
#
# Idempotent: exits 0 if the vault is already unsealed. A sealed vault at boot
# is the expected state; do not disable the seal in configuration.

set -eu

BAO_ADDR="${BAO_ADDR:-http://127.0.0.1:8200}"
KEY_FILE="${BAO_UNSEAL_KEY_FILE:-/etc/mcp-gateway/openbao.unseal}"
HEALTH_URL="${BAO_ADDR}/v1/sys/health"

if [ ! -r "$KEY_FILE" ]; then
    echo "Unseal key file not readable: $KEY_FILE" >&2
    exit 1
fi

http_code() {
    curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "$HEALTH_URL" || true
}

# Wait for the compose unit to bring the container up. The endpoint may not be
# listening for a few seconds after the systemd unit returns.
deadline=$(( $(date +%s) + ${BAO_UNSEAL_WAIT_SECONDS:-60} ))
code=""
while :; do
    code="$(http_code)"
    [ "$code" = "200" ] && break
    [ "$code" = "503" ] && break
    [ "$code" = "501" ] && break
    if [ "$(date +%s)" -ge "$deadline" ]; then
        break
    fi
    sleep 2
done

case "$code" in
    200)
        echo "OpenBao already unsealed"
        exit 0
        ;;
    503)
        ;;
    501)
        echo "OpenBao is not initialized; run 'bao operator init' once under custodianship" >&2
        exit 1
        ;;
    429|472|473)
        echo "OpenBao reports standby/DR state (HTTP $code); this single-node design expects 200 or 503" >&2
        exit 1
        ;;
    *)
        echo "OpenBao health check failed (HTTP ${code:-none}) at $HEALTH_URL" >&2
        exit 1
        ;;
esac

key="$(tr -d ' \t\r\n' < "$KEY_FILE")"
if [ -z "$key" ]; then
    echo "Unseal key file is empty: $KEY_FILE" >&2
    exit 1
fi

# Never echo the key or the response body (it can contain progress details).
response="$(curl -sS --max-time 10 -X PUT \
    --data "{\"key\":\"${key}\"}" \
    "${BAO_ADDR}/v1/sys/unseal")" || {
    echo "Unseal request failed" >&2
    exit 1
}
unset response

code="$(http_code)"
if [ "$code" = "200" ]; then
    echo "OpenBao unsealed"
    exit 0
fi

echo "OpenBao did not reach unsealed state (HTTP ${code:-none})" >&2
exit 1
