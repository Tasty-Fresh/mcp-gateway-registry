---
title: MCP Gateway Operations
---

# Operations

Status: **Proposed; local deployment artefacts validated, not applied to
production.** No production VM, DNS, certificate or tunnel change has been made.

## Production shape

One Yadro-managed Ubuntu VM:

| Resource | Initial allocation |
|---|---|
| vCPU | 4 |
| RAM | 8 GiB |
| OS disk | 40 GiB |
| Data disk | 50 GiB retained (`/srv/data`) |

Five containers: registry, auth-server, mcpgw, MongoDB, OpenBao. Caddy is a
native systemd service and the only host-facing listener.

## Bootstrap order

1. Provision the VM and data disk through W11/Yadro (separate authorisation).
2. Install container runtime and Caddy; approve the W11 Docker-host/firewall
   contract.
3. Populate `prod:/services/mcp-gateway/` in Infisical (names only in the
   deployment repository).
4. Initialise the MongoDB single-member replica set with a durable keyfile.
5. Initialise/unseal OpenBao, apply the least-privilege policy and AppRole.
6. Start registry/auth-server/mcpgw with digest-pinned images.
7. Install the Certimate certificate and start Caddy.
8. Verify health, direct registration and the virtual endpoint.
9. Run backup and isolated restore validation.
10. Cut over internal DNS and the tunnel `mcp_url` path under separate
    authorisation.

## MongoDB

- Replica set `rs0`, one member; the application requires a PRIMARY.
- Keyfile is durable and outside ephemeral storage; loss of replica-set identity
  is an outage.
- Runtime user is least-privilege on `mcp_registry`; root credentials are used
  only for initialisation.
- Audit data has a bounded TTL; capacity is monitored at 70%.

## OpenBao

- File storage, sealed at rest and at every restart, AppRole for the gateway,
  host-side unseal unit.
- Boot sequence: `openbao` -> unseal unit -> registry/auth health gate. A sealed
  vault is an egress outage, not a degraded success; alert on `sealed=true`.
- Unseal key and initial root token are held off-host in the approved custody
  mechanism; the unseal key is written once to `/etc/mcp-gateway/openbao.unseal`
  (0600 root) and is **not** mounted into a container or stored in the backup. The cold copy contains wrapped `_barrier-unseal-keys`; it is unusable without the off-host key.
- The policy grants read/write only under the gateway KV path.
- Planned restart: brief egress outage until unsealed; no credential loss.
- Data-disk restore: restore the cold copy, then unseal with the original key.
- Losing the unseal key makes the vault unrecoverable; losing
  `SECRET_KEY`/`EGRESS_CREDENTIAL_ENCRYPTION_KEY` invalidates sessions or stored
  egress credentials. Data and key must be backed up/custodied separately.
- No auto-unseal/KMS is selected; adding one is a separate security decision.

## Backup and recovery

- Nightly `mongodump --oplog --gzip` plus a cold OpenBao copy.
- Backups are encrypted, checksummed and stored outside the VM.
- Target RPO ≤ 24 h; target RTO 1–2 h.
- Restore is tested in isolation before production acceptance; a restore that
  cannot use the credentials is a failure.
- The legacy Kubernetes trial is not a recovery dependency.

## Upgrade and rollback

- Images are pinned by digest.
- Change one component at a time; run health gates; keep the previous digest set.
- Database changes must remain backward compatible for the rollback window.
- Caddy configuration is validated before reload.
- Rollback never deletes Entra registrations or backend credentials.

## Network

- Inbound: 443 to Caddy only; application ports bind loopback.
- Outbound: Entra, registered backends, OpenBao/Mongo local, backup target.
- Internal DNS only; public resolution is not required.
- Tunnel is outbound-only from the existing S02 VM.

## Observability

Metrics/logs integrate through W14. Observability is failure-isolated and
non-critical: a collector outage must not stop the gateway.

## Dependencies and outstanding items

- W11 VM lifecycle and Docker-host/firewall decision.
- Independent backup target.
- Infisical production values and OpenBao custody.
- Certimate consumer registration.
- Tunnel destination path repoint at cutover.
- Inner-nginx streaming limits are a blocking acceptance item.
