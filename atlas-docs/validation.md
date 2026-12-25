---
title: MCP Gateway Validation
---

# Validation

Status: **Automated and local-integration evidence available; live Entra,
ChatGPT and production acceptance are deferred.**

## Evidence stages

| Stage | Meaning | Current state |
|---|---|---|
| Automated regression | Unit/contract tests, no live identity | Executed for changed components. |
| Local integration | Local MongoDB/OpenBao and mocked Entra/OBO | **Executed**: full stack, virtual endpoint, multi-user catalogues, invocation denial, streaming, 100 requests, backup/restore, restart. |
| Live Entra | Owner-operated apps/groups/consent and real tokens | Deferred; owner procedure prepared. |
| ChatGPT OAuth Lab | Pre-registered client through the tunnel | Deferred; proposal prepared. |
| Production acceptance | VM, DNS, certificate, tunnel cutover | Deferred; not authorised. |

## Implemented and regression-tested

| Capability | Evidence |
|---|---|
| Transport endpoint preservation; no `/mcp` inference | Unit tests for transport decision, signed claim, n8n path. |
| Uniform virtual authorization, including `egress_auth_mode=none` | Generated-config and `/mcp-proxy` tests. |
| Streaming MCP responses through inner nginx | Rendered-config tests for buffering-off and long timeouts. |
| HTTP Basic egress, backend-bound injection | Vault-vend and proxy-injection tests. |
| Local RBAC, default-deny, per-user roles, withdrawal | Policy/store/service/enforcement tests. |
| Effective-permission view and admin API | RBAC route and service tests. |
| OAuth 2.1 discovery/PRM metadata and `offline_access` | Provider, metadata and PRM tests. |
| Admin session encrypted refresh-token storage and per-request renewal | Session renewal tests. |
| Production Compose, Caddy, MongoDB, OpenBao, backup/restore | Compose validation, Caddy adapt, rootless podman smoke, dump/restore. |

## Local integration evidence

- All four application images built from the integration revision; frontend
  build passed.
- Full Compose stack (registry, auth-server, mcpgw, MongoDB, OpenBao, Caddy)
  ran behind Caddy; `nginx -t` passed.
- `/virtual/tasty/mcp` initialised, listed namespaced tools, invoked
  `mock-a__add` and streamed SSE chunks through Caddy and nginx.
- Two controlled users received different catalogues; the second user's
  invocation of a tool outside his role was denied, and binding removal denied
  the next request.
- Explicit `/mcp-server/http` was forwarded verbatim **through the virtual
  mapping**; the n8n `/mcp` append defect did not reproduce. Direct per-server
  locations are disabled in the local fixture and remain fail-closed.
- 100 sequential tool calls returned 100/100 HTTP 200 in ~5 s.
- MongoDB dump/restore and cold OpenBao restore succeeded; the application
  served requests from restored state. OpenBao requires manual unseal after a
  restart.
- The earlier catalogue leak is fixed: a backend whose `tools/list` is denied is
  omitted instead of falling back to mapping metadata. Two users now see
  different catalogues, and invocation outside a role is denied.

## Not demonstrated

- Live Entra token issuance, refresh rotation, CA/MFA and revocation timing.
- Live ChatGPT pre-registered-client behaviour, redirect and CIMD override.
- End-to-end OBO against FreshGuard with a real human token.
- Live n8n round-trip and real backend credential rotation.
- Inner-nginx streaming under long tool calls.
- Production DNS/TLS/tunnel cutover and production restore.

Mocked OAuth/OBO results are not evidence of live Entra interoperability.

## Acceptance mapping

The accepted matrix (`S03.2` `ACCEPTANCE-MATRIX.md` v0.3) has 30 scenarios × 3
stages. Offline rows for the implemented components are covered by unit and
contract tests. Local-integration rows are partly covered by the deployment
smoke. Lab and production rows remain deferred until the owner authorises Entra
changes, a Lab tunnel run and production cutover.

## Reproducible test environment

- Frontend: 56/56 suites, 444/444 tests, 5/5 snapshots; production build passes.
- Backend host run: 8698 passed, 4 environment-only failures (missing
  `botocore[crt]`/`mcpscanner`), 8 skipped.
- Clean image run (`localhost/mcp-test:s03.3`, app venv + declared scanner):
  the four previously failing rows pass (9/9).
- No gateway-code regression remains; use the test image for a fully clean
  dependency set.

## Design-version binding

These results apply to the S03.3 integration branch and the artefacts recorded in
`S03/evidence/implementation/`. A later change to enforcement, token handling or
the deployment shape requires a new validation run; a failed test is a defect or
an owner waiver, never an edited expectation.


## S03.4 live rebuild (Lab)

- ChatGPT upgrade continuity, measured renewal (new token after prior expiry, no
  reauth; refresh-grant log unavailable), restart recovery, virtual catalogue
  reconstruction.
- FreshGuard OBO PASS with human token; target audience/scope `access_as_user`;
  no service identity substitution.
- Granular RBAC local matrix: 14 scenarios; admin/consumer eligibility, no-binding
  deny, tool-level ACL, overlapping roles, per-user catalogue, direct/virtual
  bypass, stale-cache denial, withdrawal, OBO permission enforcement.
- `TOOL_REFRESH_ENABLED` mapping-served tools bypass per-user filtering; default
  off and deployment validation rejects it with per-user RBAC.
- Native clients, workspace central refresh, CA/MFA/revocation and
  `mcpGatewayUser` live consumer acceptance remain outstanding.
