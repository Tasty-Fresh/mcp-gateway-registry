---
title: MCP Gateway Architecture
---

# Architecture

Status: **Accepted; local implementation.** Production is not yet deployed.

## Components

| Component | Responsibility |
|---|---|
| Caddy | Sole host listener; TLS termination; streaming proxy to the registry. |
| Registry | FastAPI control plane, React administration UI, nginx request routing, Lua virtual aggregation. |
| Auth server | Entra OIDC login, `/validate`, `/mcp-proxy`, egress credential resolution and OBO. |
| MCPGW | "AI Registry" MCP tools (`list_services`, `search_registry`, discovery helpers). |
| MongoDB | Registry data, roles, users, bindings, sessions, audit; single-member replica set. |
| OpenBao | Backend egress credentials (KV v2); AppRole access. |
| MCP OAuth Broker | **Not deployed.** Withdrawn fallback; direct Entra OAuth 2.1 is the accepted path. |

## Request paths

```text
Consumer MCP client
  └─ HTTPS /virtual/tasty/mcp
       └─ auth-server /validate  (Entra access token, role + tool policy)
            └─ Lua virtual router (namespaced tool -> backend + original tool)
                 └─ /mcp-proxy/<backend>  (egress credential/OBO injection)
                      └─ registered backend MCP endpoint
```

- Direct server paths `/<server>/mcp` use the same `/validate` + `/mcp-proxy`
  boundary.
- `egress_auth_mode=none` backends also pass through `/validate` and
  `/mcp-proxy`; there is no unvalidated direct-proxy branch.
- `/airegistry-tools/mcp` is the registry-tools surface (MCPGW), not the
  consumer aggregate endpoint.

## Identity and token planes

1. **MCP client to gateway:** Entra OAuth 2.1 access token, validated as a
   resource token. Clients hold their own access and refresh tokens.
2. **Gateway administrative web session:** opaque server-side session with an
   encrypted Entra refresh token for renewal; absolute and inactivity bounds.
3. **Gateway to backend:** OpenBao-stored credentials, per-user OAuth, or Entra
   OBO. Client credentials are never forwarded to backends.
4. **MCP transport session:** `Mcp-Session-Id`; not authentication.

## Trust boundaries

- The registry is trusted. Registered backends are not; caller credentials and
  cookies are stripped before forwarding.
- `/validate` mints a signed internal token binding the resolved backend,
  identity, scopes and transport decision. `/mcp-proxy` trusts only that token
  and a backend-bound marker.
- OBO exchanges the user's Entra assertion for a backend-audienced token; the
  gateway's own identity is never presented as the user.
- OpenBao holds egress secrets; MongoDB never stores plaintext backend
  credentials.

## Deployment shape

One Yadro-managed VM, five containers plus native Caddy:

- 4 vCPU / 8 GiB RAM / 40 GiB OS + 50 GiB retained data (initial allocation).
- MongoDB single-member replica set with a durable keyfile.
- OpenBao file storage, AppRole, host-side unseal.
- Caddy with a Certimate-issued certificate; no Traefik dependency.
- Existing S02 tunnel VM retained initially; tunnel destination path repoints to
  `/virtual/tasty/mcp` during cutover.

See [Operations](operations.md) for bootstrap, backup and recovery.
