#!/usr/bin/env bash
# Nightly / pre-change backup for the MCP Gateway VM (S03.3).
#
# Produces, in a staging directory:
#   mongodb-<UTC>.archive.gz.age   mongodump --oplog --gzip (all databases)
#   openbao-<UTC>.tar.gz.age       cold copy of the file-backend data directory
#   SHA256SUMS                     checksums of the encrypted artefacts
#   manifest.txt                   non-secret metadata (timestamp, images)
#
# Then uploads to an OFF-VM target with rclone and applies retention:
#   30 daily copies, 12 monthly copies.
#
# Requirements (W11/Ansible installs these; this script fails closed without
# them): age, rclone, tar, sha256sum, and a configured BACKUP_REMOTE plus
# BACKUP_AGE_RECIPIENT. The target must not be this VM; RustFS is a candidate
# but its W05.2 deployment is not applied, so no target is approved yet.
#
# Usage:
#   sudo BACKUP_REMOTE=s3:rustfs/mcp-gateway \
#        BACKUP_AGE_RECIPIENT=age1... \
#        COMPOSE_ENV_FILE=/etc/mcp-gateway/production.env \
#        /opt/mcp-gateway/deploy/production/backup.sh
#
# --local-only (or BACKUP_ALLOW_LOCAL=1) skips upload for a drill. It never
# skips encryption. A local-only artifact is not a disaster-recovery backup.

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${COMPOSE_FILE:-${SCRIPT_DIR}/docker-compose.prod.yml}"
DATA_ROOT="${MCP_DATA_ROOT:-/srv/data}"
STAGING="${BACKUP_STAGING:-${DATA_ROOT}/backup/staging}"
REMOTE="${BACKUP_REMOTE:-}"
AGE_RECIPIENT="${BACKUP_AGE_RECIPIENT:-}"
RETENTION_DAILY_DAYS="${RETENTION_DAILY_DAYS:-30}"
RETENTION_MONTHLY_DAYS="${RETENTION_MONTHLY_DAYS:-366}"
LOCAL_ONLY=0

if [ "${1:-}" = "--local-only" ] || [ "${BACKUP_ALLOW_LOCAL:-0}" = "1" ]; then
    LOCAL_ONLY=1
fi

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

command -v age >/dev/null 2>&1 || die "age is required for encrypted backups"
command -v tar >/dev/null 2>&1 || die "tar is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
[ -n "$AGE_RECIPIENT" ] || die "BACKUP_AGE_RECIPIENT is required (age public key)"
if [ "$LOCAL_ONLY" -eq 0 ]; then
    command -v rclone >/dev/null 2>&1 || die "rclone is required for off-VM upload"
    [ -n "$REMOTE" ] || die "BACKUP_REMOTE is required (off-VM rclone target); use --local-only only for a drill"
fi

if [ -n "${COMPOSE_ENV_FILE:-}" ]; then
    [ -r "$COMPOSE_ENV_FILE" ] || die "COMPOSE_ENV_FILE not readable: $COMPOSE_ENV_FILE"
fi

if command -v docker >/dev/null 2>&1; then
    COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
else
    die "docker compose (or docker-compose) is required"
fi

compose() {
    if [ -n "${COMPOSE_ENV_FILE:-}" ]; then
        "${COMPOSE[@]}" --env-file "$COMPOSE_ENV_FILE" -f "$COMPOSE_FILE" "$@"
    else
        "${COMPOSE[@]}" -f "$COMPOSE_FILE" "$@"
    fi
}

[ -d "${DATA_ROOT}/openbao" ] || die "OpenBao data directory missing: ${DATA_ROOT}/openbao"
mkdir -p "$STAGING"
chmod 0700 "$STAGING"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$(mktemp -d "${STAGING}/.work-${STAMP}-XXXXXX")"
OUT="${STAGING}/${STAMP}"
mkdir -p "$OUT"
chmod 0700 "$OUT"

OPENBAO_STOPPED=0
cleanup() {
    if [ "$OPENBAO_STOPPED" -eq 1 ]; then
        log "cleanup: restarting OpenBao after interrupted backup"
        compose start openbao >/dev/null 2>&1 || true
        "${SCRIPT_DIR}/openbao/unseal.sh" || log "WARNING: OpenBao is still sealed; run the unseal unit"
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

log "MongoDB dump (--oplog --gzip) ..."
MONGO_RAW="${WORK}/mongodb-${STAMP}.archive.gz"
compose exec -T mongodb sh -c \
    'mongodump --host 127.0.0.1 --username "$MONGO_INITDB_ROOT_USERNAME" --password "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --oplog --gzip --archive' \
    > "$MONGO_RAW"
[ -s "$MONGO_RAW" ] || die "mongodump produced an empty archive"

log "OpenBao cold copy (stop -> tar -> start -> unseal) ..."
OPENBAO_RAW="${WORK}/openbao-${STAMP}.tar.gz"
compose stop --time 30 openbao >/dev/null
OPENBAO_STOPPED=1
tar -C "$DATA_ROOT" -czf "$OPENBAO_RAW" openbao
[ -s "$OPENBAO_RAW" ] || die "OpenBao archive is empty"
compose start openbao >/dev/null
OPENBAO_STOPPED=0
if ! "${SCRIPT_DIR}/openbao/unseal.sh"; then
    log "ERROR: OpenBao restarted but is sealed. The production service is degraded." >&2
    exit 2
fi

log "Checksums and encryption ..."
MONGODB_AGE="${OUT}/mongodb-${STAMP}.archive.gz.age"
OPENBAO_AGE="${OUT}/openbao-${STAMP}.tar.gz.age"
age -r "$AGE_RECIPIENT" -o "$MONGODB_AGE" "$MONGO_RAW"
age -r "$AGE_RECIPIENT" -o "$OPENBAO_AGE" "$OPENBAO_RAW"

# Remove plaintext from the staging filesystem. shred is best-effort on
# overlay/tmpfs; the artifacts are already encrypted at this point.
shred -u "$MONGO_RAW" 2>/dev/null || rm -f "$MONGO_RAW"
shred -u "$OPENBAO_RAW" 2>/dev/null || rm -f "$OPENBAO_RAW"

(cd "$OUT" && sha256sum ./*.age > SHA256SUMS)

{
    echo "timestamp=${STAMP}"
    echo "host=$(hostname -f 2>/dev/null || hostname)"
    echo "data_root=${DATA_ROOT}"
    echo "openbao=${OPENBAO_AGE##*/}"
    echo "mongodb=${MONGODB_AGE##*/}"
    if compose_config="$(compose config --images 2>/dev/null)"; then
        printf '%s\n' "$compose_config" | sed 's/^/image=/'
    fi
} > "${OUT}/manifest.txt"

if [ "$LOCAL_ONLY" -eq 1 ]; then
    log "local-only backup complete: $OUT"
    log "This is NOT off-VM and must not be treated as disaster recovery."
else
    DEST_DAILY="${REMOTE%/}/daily/${STAMP}"
    log "uploading to ${DEST_DAILY} ..."
    rclone copy "$OUT" "$DEST_DAILY" --immutable --checksum

    if [ "$(date -u +%d)" = "01" ]; then
        DEST_MONTHLY="${REMOTE%/}/monthly/$(date -u +%Y-%m)"
        log "monthly copy to ${DEST_MONTHLY} ..."
        rclone copy "$OUT" "$DEST_MONTHLY" --immutable --checksum
    fi

    log "applying remote retention (${RETENTION_DAILY_DAYS}d daily, ${RETENTION_MONTHLY_DAYS}d monthly) ..."
    rclone delete --min-age "${RETENTION_DAILY_DAYS}d" "${REMOTE%/}/daily" || true
    rclone delete --min-age "${RETENTION_MONTHLY_DAYS}d" "${REMOTE%/}/monthly" || true
fi

# Local staging keeps only recent copies; the authoritative copies leave the VM.
find "$STAGING" -mindepth 1 -maxdepth 1 -type d -mtime +2 -exec rm -rf {} + 2>/dev/null || true
log "backup complete: $OUT"
