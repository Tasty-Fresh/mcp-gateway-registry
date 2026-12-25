# MCP Gateway production deployment artefacts (S03.3)

**Status: NOT APPLIED.** These files are a production-shaped local artefact for
owner review and validation. No host was provisioned, no DNS/tunnel/certificate
or credential was changed, and nothing in this directory has been deployed.
The design source is `S03/design/PRODUCTION-TOPOLOGY.md`.

The runtime shape is deliberately small: one VM, five containers
(`registry`, `auth-server`, `mcpgw`, `mongodb`, `openbao`), native Caddy on
:443, and per-service state under `/srv/data`. There is no Traefik, no
Kubernetes, no broker and no OpenBao `-dev` mode.

## Artefacts

| File | Purpose |
|---|---|
| `docker-compose.prod.yml` | Five-service production Compose; digest image vars, restart policies, healthchecks, resource limits, loopback-only ports, bind mounts under `MCP_DATA_ROOT` |
| `Caddyfile` | Native Caddy 2.11.x TLS termination for `mcpgate.tastytrucks.com.au`; streaming-friendly proxy; HSTS/security headers; JSON access log |
| `mongodb/init-app-user.py` | Idempotently creates/converges the least-privilege `readWrite`+`dbAdmin` runtime user |
| `openbao/bao.hcl` | File-backend, sealed, non-dev OpenBao server config |
| `openbao/policy-mcp-gateway.hcl` | Least-privilege AppRole policy for `secret/data/mcp/*` |
| `openbao/bootstrap.sh` | Idempotent KV mount + policy + AppRole role; verifies CRUD and denial |
| `openbao/unseal.sh` | Host-side unseal via loopback API (key never enters a container) |
| `openbao/mcp-gateway-openbao-unseal.service` | systemd oneshot unit for the unseal script |
| `backup.sh` | `mongodump --oplog --gzip` + cold OpenBao copy; age encryption; SHA-256; rclone off-VM; 30 daily / 12 monthly retention |
| `restore.sh` | Guarded isolated restore: refuses `/srv/data`; decrypts, verifies, restores Mongo and OpenBao files; leaves start/unseal manual |
| `validate.sh` | Digest check, `docker compose config`, YAML parse, `bash -n`, Caddy adapt when available |
| `env/*.env.example` | Non-secret examples showing the key names and file contract |
| `env/production.env.example` | Non-secret deployment values and digest placeholders |

## Reconciliation to upstream 1.41.0 (S03.4)

The ported S03.3 assets were audited against the 1.41.0 tree
(`build-config.yaml`, `.github/workflows/build-*.yml`,
`terraform/aws-ecs/variables.tf`, `docker/docker-entrypoint.sh`,
`registry/core/config.py`, `registry/secrets/factory.py`).

**Image identity.** Upstream 1.41.0 publishes
`public.ecr.aws/p3v1o3c6/{registry,auth-server,mcpgw}:1.41.0`. Production must
run the Tasty Fresh build of that base *with the overlay* (virtual egress, admin
session renewal), from
`ghcr.io/tasty-fresh/mcp-gateway-{registry,auth-server,mcpgw}`, pinned by
`@sha256:`. The bare upstream images are not a substitute: they lack overlay
code. `:1.41.0` is the provenance anchor, not the deploy reference.

| Area | S03.3 port | 1.41 reality | Change |
|---|---|---|---|
| Init interpreter | `python …` (base interpreter) | venv at `/app/.venv`; base Python has no `motor`/`pymongo` | `/app/.venv/bin/python` for both scripts |
| Consumer scope | none | `init-mongodb-ce.py` resolves JSON from `Path(__file__).parent` | mount `scripts/gateway-consumer.json` over `/app/scripts/…` so the reviewed scope is seeded; `CONSUMER_GROUP_ID` optional in `mongodb-init.env` |
| `OPENBAO_ROLE` | set to a role name | unused for `approle` (only `kubernetes`) | removed; explicit `OPENBAO_AUTH_MOUNT: approle` |
| auth-server vault | registry-only | 1.41 gives auth-server its own secret-store client; factory raises without `OPENBAO_ADDR` | full `SECRET_STORE_BACKEND`/`OPENBAO_*` block + `EGRESS_CREDENTIAL_ENCRYPTION_KEY` in `auth-server.env` |
| SSRF guard | unset | default denies private IPs | `SSRF_ALLOWED_CIDRS=192.168.100.0/24` on registry **and** auth-server (the proxy hop enforces it) |
| `OAUTH2_ALLOWED_REDIRECT_URIS` | set on registry to the callback URI | auth-server-only post-login return allowlist; the callback is not a valid entry | moved to auth-server, value `${MCP_PUBLIC_URL}/` |
| mcpgw healthcheck | `nc -z` TCP accept | app exposes `GET /health`; `curl` present | HTTP healthcheck |
| OAuth 2.1 direct path | described as a code patch | **already present in 1.41**: v2.0 token endpoint advertised, `ENTRA_SCOPE_FORMAT` defaults to `v2`, Entra serves per-server PRM for every server (issue #990), OIDC scopes emitted bare | no deploy change; no broker, no patch. `PER_SERVER_PRM_ALL_PROVIDERS` stays `false` (non-Entra escape hatch) |
| Mongo command | 1.41 default | same, plus our `--wiredTigerCacheSizeGB=1` for a shared VM | intentional divergence (kept) |
| OpenBao | 1.41 compose uses `-dev` | production forbids it | intentional divergence (kept) |
| Root/app DB users | one `DOCUMENTDB_USERNAME` | 1.41 uses the same variable for root and app | intentional divergence: `MONGO_ROOT_PASSWORD` + least-privilege app user |

**Not reconciled here (out of scope, tracked elsewhere):** the inner-nginx
`proxy_buffering on` + 30 s `proxy_read_timeout` streaming risk (app image
change; `S03/evidence/rebuild-stack/OPS-ACCEPTANCE.md`), and the nginx
package advisory verdict recorded there.

## Required secrets (names only)

Rendered by Ansible to `/etc/mcp-gateway/*.env` with mode `0400 root:root`;
never committed and never in Compose `environment:`.

From Infisical `prod:/services/mcp-gateway/`:

- `MONGO_ROOT_PASSWORD` — root/admin password, used only by `mongodb` and the
  one-shot `mongodb-init`. **Added by this workstream** so the runtime user can
  be least-privilege.
- `MCP_APP_DB_PASSWORD` — least-privilege application DB password, used by
  `registry` and `auth-server` via `DOCUMENTDB_PASSWORD`. **Added by this
  workstream.**
- `SECRET_KEY` — immutable state; signs internal JWTs/session cookies and
  derives credential keys. Must be byte-identical across registry/auth.
- `EGRESS_CREDENTIAL_ENCRYPTION_KEY` — immutable state; AEAD key for stored
  egress credentials. Required by **both** registry and auth-server env files
  (1.41 gives the auth server its own secret-store client).
- `AUTH_SERVER_NGINX_MARKER_SECRET` — required when egress auth is enabled.
- `ENTRA_CLIENT_SECRET` — Entra token exchange.
- `OPENBAO_ROLE_ID`, `OPENBAO_SECRET_ID` — issued by `openbao/bootstrap.sh`.
- `CERT_CONSUMER_TOKEN` — Certimate certificate consumer; never in Git.

Password-manager custody only (not Infisical, not the host app files):

- `OPENBAO_UNSEAL_KEY` — one copy in the company password manager and one
  root-only file `/etc/mcp-gateway/openbao.unseal` (0600).
- `OPENBAO_ROOT_TOKEN` — bootstrap only; stored in the password manager and not
  left on the host.

Non-secret deployment values (tenant/client/group IDs, URLs, CIDRs, ports,
resource limits) belong in Ansible vars / `service.yaml`. Ansible renders them
into the per-service env files (or `/etc/mcp-gateway/production.env` for
compose-level interpolation), never into Git.

> **Contract change to note:** `design/PRODUCTION-TOPOLOGY.md` §7.2 lists one
> `DOCUMENTDB_PASSWORD` for root/app/init. This implementation separates root
> credentials (`MONGO_ROOT_PASSWORD`) from the runtime user
> (`MCP_APP_DB_PASSWORD`) so the application never holds cluster-admin
> credentials. The design's `DOCUMENTDB_PASSWORD` name is retained *inside*
> the app env files, but its value is now the restricted user's password.

## Host data-directory ownership

Ansible must create these under `MCP_DATA_ROOT` and set ownership before first
start; the containers do not get broad capabilities to fix them at runtime.

| Path | Owner | Mode | Notes |
|---|---|---|---|
| `/srv/data/mongodb/db`, `/srv/data/mongodb/config` | `999:999` | `0750` | mongod runs as `mongodb` |
| `/srv/data/openbao` | `100:1000` | `0750` | OpenBao runs as uid 100 (`user:` + `SKIP_CHOWN=1`) |
| `/srv/data/registry/{servers,agents,models}` | `1000:1000` | `0750` | registry/mcpgw run as `appuser` |
| `/srv/data/registry/{logs,audit-logs,security-scans}` | `1000:1000` | `0750` | writable log/scan directories |
| `/srv/data/auth-server/logs` | `1000:1000` | `0750` | auth-server logs |
| `/etc/mcp-gateway/mongodb.keyfile` | `root:999` | `0440` | read-only into mongod |

The registry models directory is mounted read-only; pre-provision
`all-MiniLM-L6-v2` at install so the registry does not try to download it at
runtime.

## MongoDB keyfile custody

`/etc/mcp-gateway/mongodb.keyfile` is replica-set state, not configuration.

- Generate **once**: `openssl rand -base64 756 > /etc/mcp-gateway/mongodb.keyfile`
- `chown root:999`, `chmod 0440`, never world-readable.
- Mounted read-only at `/etc/mongodb/replica.key`.
- Never regenerate it. Changing it breaks the shared secret the set was
  initialised with, prevents adding members later and is unsupported.
- It is not under `/srv/data`, not in a named volume and not in `emptyDir`.
- Store a copy with the same custodianship as the OpenBao unseal key; losing it
  means the replica-set members cannot authenticate to each other, but a
  standalone restore is still possible from a dump.

## OpenBao custody and bootstrap

1. Start only OpenBao:
   `docker compose ... up -d openbao`
2. Initialise once, under custodianship:
   `docker compose ... exec -T openbao bao operator init -key-shares=1 -key-threshold=1 -format=json`
   Write the unseal key to the password manager and to
   `/etc/mcp-gateway/openbao.unseal` (0600 root). Store the root token in the
   password manager; do not leave it on disk.
3. Unseal: `systemctl start mcp-gateway-openbao-unseal.service` (or run
   `openbao/unseal.sh`). The vault is sealed on every boot by design.
4. Bootstrap KV/policy/AppRole:
   `docker compose ... exec -T openbao /openbao/bootstrap/bootstrap.sh`
   Run it with `BAO_TOKEN` set to the root token for that one command; the
   script prints `OPENBAO_ROLE_ID`/`OPENBAO_SECRET_ID` for Infisical and
   verifies the policy denies `secret/not-allowed`.
5. Remove the root token from the environment/shell and keep it only in the
   password manager. The application uses AppRole only.

The compose service runs OpenBao as uid 100 with `cap_drop: ALL` and
`SKIP_CHOWN=1`; `/srv/data/openbao` must already be owned `100:1000`. This was
smoke-tested with the real image (`evidence/.../08-openbao-nonroot.txt`).

`disable_mlock = true` is set because the container has no `CAP_IPC_LOCK`.
Keep host swap off (or encrypted) for this VM, or grant IPC_LOCK and a memlock
ulimit and flip the setting — record the trade-off either way.

## Bootstrap order (dependency-correct)

```text
1  VM exists, host key enrolled, data disk mounted at /srv/data        [W11]
2  packages, dirs, docker/podman, Caddy unit, log rotation              [W11]
3  Infisical prod:/services/mcp-gateway/ keys exist                     [owner]
4  render /etc/mcp-gateway/{mongodb,mongodb-init,registry,auth-server,mcpgw}.env
   and production.env (0400; no secret output)                          [Ansible]
5  docker compose up -d mongodb
6  docker compose --profile init run --rm mongodb-init
   (rs.initiate, indexes, TTL, admin scopes, least-privilege app user)
7  docker compose up -d openbao
8  unseal unit (custodian key)
9  openbao/bootstrap.sh (KV mount, policy, AppRole)
10 docker compose up -d registry auth-server mcpgw
11 certificate-consumer fetch + systemctl reload caddy                  [W12]
12 health gates (design §11.4), including streaming and audit client IP
```

Steps 3, 4, 8 and 9 block until owner/admin and W11 provisioning exist. Today
`prod:/services/*` is empty for this service.

## W11 / platform dependencies (not satisfied by this repo)

- **Container/firewall integration decision** (`PRODUCTION-TOPOLOGY.md` §12.3):
  the firewall role refuses a host with `docker.sock`. Option A (supported
  `DOCKER-USER`/nftables exception) is the preferred request; this Compose file
  publishes only loopback ports, which makes the exception narrow.
- VM provisioning (`iac/onprem/prod/mcp-gateway/`), data disk, static address.
- Native Caddy 2.11.x package/unit and `/etc/ssl/mcp-gateway` certificate paths.
- `age`, `rclone`, and an approved **off-VM** backup target (RustFS W05.2 is
  proposed, not applied).
- Certimate consumer registration for `mcp-gateway-tls` and reload wiring.

## Validation

From the repository root:

```sh
deploy/production/validate.sh
docker-compose -f deploy/production/docker-compose.prod.yml config   # with env vars set
bash -n deploy/production/backup.sh deploy/production/restore.sh \
        deploy/production/openbao/*.sh
caddy adapt --config deploy/production/Caddyfile --adapter caddyfile
```

Local podman smoke evidence (Mongo PRIMARY across restart; OpenBao
unseal/AppRole CRUD/deny; `mongodump --oplog` + `mongorestore --oplogReplay`;
OpenBao non-root startup) is under
`S03/evidence/implementation/deployment/`. Images were not pulled for the
application services; the smoke covers the two stateful dependencies only.

## Cutover outline (separately authorised)

1. Build the VM and converge; Caddy serves the wildcard. Run all design §11.4
   gates using `curl --resolve` so DNS is untouched. Streaming (AC-29) and the
   audited real client IP are **blocking** gates.
2. Owner/DNS admin changes the internal record from CNAME to `A <VM_IP>`.
3. Verify from `work`: Entra login, `/virtual/tasty/mcp` PRM, one tool call.
4. Repoint the tunnel `mcp_url` path from `/airegistry-tools/mcp` to
   `/virtual/tasty/mcp` (S02 authorisation). DNS reuse does not change the path.
5. Leave the legacy cluster untouched (LEGACY-CLOSURE).

## Rollback outline

- Application rollback: restore the previous digest set in
  `production.env`, `docker compose pull`, `up -d`, re-run the init profile to
  reconcile indexes/scopes. Take a pre-change backup first.
- Database rollback: if the new version wrote data the old one cannot read,
  restore the pre-change Mongo dump into the same 1-member set; do not assume a
  tag downgrade is sufficient.
- DNS: repointing the internal record to `192.168.100.61` restores the previous
  state, which is the legacy path already returning 503. It is not service
  restoration; real recovery is fix-forward on the VM.
- OpenBao: restoring the file directory without the original unseal key leaves
  the vault sealed. Key loss is unrecoverable without a rekey ceremony.

## Known limitations

- No application image was built or pulled here, so end-to-end health was not
  tested; only Compose/config/static and the Mongo/OpenBao smoke were.
- Streaming through the registry's **inner** nginx (buffering, 30 s timeout) is
  an application-image defect and remains a blocking acceptance risk.
- The Compose bridge peer seen by the inner nginx depends on the runtime's
  NAT/userland-proxy behaviour. `TRUSTED_REAL_IP_CIDRS` defaults to loopback +
  the deterministic `172.28.0.1` gateway; verify the audit `client_ip` gate and
  narrow it if the runtime presents a different source.
- Backup target identity and credentials are not approved; `backup.sh` refuses
  to run without `BACKUP_REMOTE` and encryption.
- `age` and `rclone` are not installed on the current Lab host; backup/restore
  were syntax-checked, not executed.
