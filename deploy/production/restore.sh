#!/usr/bin/env bash
# Isolated restore helper for the MCP Gateway VM (S03.3).
#
# This script NEVER touches the production data root. It restores a MongoDB
# archive into an explicitly provided isolated mongod/mongorestore target and
# unpacks an OpenBao cold-copy archive into a new, empty target directory.
# Starting the isolated stack and unsealing it remain manual, so a restore
# drill cannot accidentally attach to /srv/data or the production compose
# project.
#
# Usage:
#   sudo RESTORE_ISOLATED=1 \
#        BACKUP_AGE_IDENTITY=/root/age-identity.txt \
#        RESTORE_MONGO_URI='mongodb://root:***@127.0.0.1:27018/?replicaSet=rs0&authSource=admin' \
#        /opt/mcp-gateway/deploy/production/restore.sh \
#          --mongo /backup/mongodb-....archive.gz.age \
#          --openbao /backup/openbao-....tar.gz.age \
#          --checksums /backup/SHA256SUMS \
#          --target-data-root /srv/restore-drill-2026-12-23 \
#          --yes
#
# Requirements: age, sha256sum, tar. mongorestore is run from the pinned mongo
# image when it is not installed on the host.
#
# Outline after this script:
#   1. MCP_DATA_ROOT=<target> COMPOSE_PROJECT_NAME=mcp-restore \
#      docker compose ... up -d mongodb openbao
#   2. unseal OpenBao with the custodian key (never the production unseal unit)
#   3. run the init profile against the target to reconcile indexes/scopes
#   4. start the app with a Lab hostname; verify KV keys BY NAME only
#   5. record duration/result, then destroy the throwaway VM/stack

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MONGO_ARCHIVE=""
OPENBAO_ARCHIVE=""
CHECKSUMS=""
TARGET_DATA_ROOT=""
ASSUME_YES=0

usage() {
    sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --mongo) MONGO_ARCHIVE="${2:-}"; shift 2 ;;
        --openbao) OPENBAO_ARCHIVE="${2:-}"; shift 2 ;;
        --checksums) CHECKSUMS="${2:-}"; shift 2 ;;
        --target-data-root) TARGET_DATA_ROOT="${2:-}"; shift 2 ;;
        --yes) ASSUME_YES=1; shift ;;
        -h|--help) usage 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

[ "${RESTORE_ISOLATED:-0}" = "1" ] || die "set RESTORE_ISOLATED=1; this script is for drills only"
[ "$ASSUME_YES" -eq 1 ] || die "pass --yes after confirming the target is isolated"
[ -n "$TARGET_DATA_ROOT" ] || die "--target-data-root is required"
[ -n "$MONGO_ARCHIVE" ] || die "--mongo is required"
[ -f "$MONGO_ARCHIVE" ] || die "MongoDB archive not found: $MONGO_ARCHIVE"
[ -f "$OPENBAO_ARCHIVE" ] || die "OpenBao archive not found: $OPENBAO_ARCHIVE"

# --- Guard: never target production state (before any tool work) ---------
PROD_ROOT="$(realpath -m "${MCP_DATA_ROOT:-/srv/data}")"
TARGET_ROOT="$(realpath -m "$TARGET_DATA_ROOT")"
[ "$TARGET_ROOT" != "/" ] || die "refusing to restore into /"
if [ "$TARGET_ROOT" = "$PROD_ROOT" ]; then
    die "refusing to restore into the configured production data root: $PROD_ROOT"
fi
case "$TARGET_ROOT" in
    /srv/data|/srv/data/*) die "refusing any target under /srv/data; use a throwaway path such as /srv/restore-drill" ;;
esac

command -v age >/dev/null 2>&1 || die "age is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

AGE_IDENTITY="${BACKUP_AGE_IDENTITY:-}"
[ -n "$AGE_IDENTITY" ] || die "BACKUP_AGE_IDENTITY is required"
[ -r "$AGE_IDENTITY" ] || die "age identity not readable: $AGE_IDENTITY"

if [ -n "$CHECKSUMS" ]; then
    [ -f "$CHECKSUMS" ] || die "checksums file not found: $CHECKSUMS"
    log "verifying ciphertext checksums ..."
    ( cd "$(dirname "$CHECKSUMS")" && sha256sum -c "$(basename "$CHECKSUMS")" )
fi

WORK="$(mktemp -d)"
chmod 0700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

log "decrypting artefacts into a private temporary directory ..."
age -d -i "$AGE_IDENTITY" -o "${WORK}/mongodb.archive.gz" "$MONGO_ARCHIVE"
age -d -i "$AGE_IDENTITY" -o "${WORK}/openbao.tar.gz" "$OPENBAO_ARCHIVE"
[ -s "${WORK}/mongodb.archive.gz" ] || die "decrypted MongoDB archive is empty"
[ -s "${WORK}/openbao.tar.gz" ] || die "decrypted OpenBao archive is empty"

# --- MongoDB --------------------------------------------------------------
RESTORE_MONGO_URI="${RESTORE_MONGO_URI:-}"
[ -n "$RESTORE_MONGO_URI" ] || die "RESTORE_MONGO_URI must point at the isolated mongod"
log "restoring MongoDB (--oplogReplay --gzip) into the isolated target ..."

if command -v mongorestore >/dev/null 2>&1; then
    mongorestore --uri "$RESTORE_MONGO_URI" --oplogReplay --gzip \
        --archive="${WORK}/mongodb.archive.gz"
else
    [ -n "${MCP_MONGO_IMAGE:-}" ] || die "MCP_MONGO_IMAGE is required when mongorestore is not installed"
    RUNTIME="${CONTAINER_RUNTIME:-docker}"
    "$RUNTIME" run --rm -i --network "${RESTORE_NETWORK:-host}" "$MCP_MONGO_IMAGE" \
        mongorestore --uri "$RESTORE_MONGO_URI" --oplogReplay --gzip --archive \
        < "${WORK}/mongodb.archive.gz"
fi

# --- OpenBao --------------------------------------------------------------
OPENBAO_TARGET="${TARGET_ROOT}/openbao"
mkdir -p "$OPENBAO_TARGET"
if [ -n "$(ls -A "$OPENBAO_TARGET" 2>/dev/null)" ]; then
    die "OpenBao target is not empty: $OPENBAO_TARGET"
fi

log "unpacking OpenBao cold copy into ${OPENBAO_TARGET} ..."
tar -C "$TARGET_ROOT" -xzf "${WORK}/openbao.tar.gz"

log "restore artefacts applied. Remaining steps are manual:"
cat <<EOF
1. Start an ISOLATED stack with the target data root:
   MCP_DATA_ROOT=${TARGET_ROOT} COMPOSE_PROJECT_NAME=mcp-restore \\
     docker compose --env-file /etc/mcp-gateway/production.env \\
     -f ${SCRIPT_DIR}/docker-compose.prod.yml up -d mongodb openbao
2. Unseal the isolated OpenBao with the custodian key. Do not reuse the
   production unseal unit or the production loopback port.
3. Reconcile indexes/scopes against the isolated Mongo:
   MCP_DATA_ROOT=${TARGET_ROOT} COMPOSE_PROJECT_NAME=mcp-restore \\
     docker compose --env-file /etc/mcp-gateway/production.env \\
     -f ${SCRIPT_DIR}/docker-compose.prod.yml --profile init run --rm mongodb-init
4. Bring up the app with a Lab hostname and run the health gates. Verify KV
   entries BY NAME only; never print secret values.
5. Record RTO and result, then destroy the throwaway stack/VM.
EOF
