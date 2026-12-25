---
title: MCP Gateway Security and Access
---

# Security and access

Status: **Accepted; local implementation.** No production Entra change has been
made by this workstream.

## Identity

Entra is the only workforce identity authority.

| Entra group | Gateway role | Purpose |
|---|---|---|
| `mcpGatewayAdmin` (`2731402f-…`) | `registry-admins` | Control-plane administration. |
| Consumer group (created by the owner) | `gateway-consumer` baseline | Consumer eligibility; granular rights are granted in the gateway. |

- No separate Entra group is created per MCP, tool or permission combination.
- Identity is keyed on Entra `(tid, oid)`. UPN/email/display name are lookup only.
- Administrators manage users, roles, bindings, servers, virtual membership and
  effective permissions in the gateway.

## Authorization model

- `mcp_scopes` remains the role/permission document: server/method/tool rules and
  UI permissions. `gateway-consumer` is the baseline role.
- `gateway_users` records identity, status and last-seen.
- `user_role_bindings` grants a user a reusable role.
- Default-deny: no binding means no server or tool access. New users and newly
  discovered tools are denied until explicitly granted.
- `virtual/tasty` reachability is an explicit rule; it does not grant a user
  access by itself. A role binding and tool rules still apply.

## Enforcement

- Direct and virtual invocations both pass through the auth server's `/validate`
  and `/mcp-proxy` boundary.
- `tools/list` and REST discovery are filtered; `tools/call` is denied
  server-side, not merely hidden.
- Catalogue caches are short-lived and keyed to a policy generation; stale-allow
  is forbidden and a store failure denies.
- Application-local withdrawal (binding removal, role change, user disable) is
  effective by the next invocation. No blanket permission-staleness window is
  applied. Entra group/account revalidation is a separate policy.

## Token custody

- MCP clients hold their own direct-Entra access and refresh tokens.
- The gateway holds its administrative web-session credentials (Encrypted Entra
  refresh token) with absolute and inactivity bounds.
- Backend credentials remain in OpenBao and are injected only at `/mcp-proxy`
  for the resolved backend.
- No gateway-issued consumer OAuth token, broker, or second authorization server.

## Backend authentication

| Mode | Credential location | Notes |
|---|---|---|
| No auth | none | Still passes authorization and the `/mcp-proxy` boundary. |
| Basic | OpenBao | Operator credential per server; never returned to clients. |
| Static bearer / PAT | OpenBao | Data-plane credential, separate from discovery. |
| Entra OBO | Entra | Per-request exchange; human identity preserved. |
| Per-user OAuth | OpenBao | Retained; not required for production acceptance. |

## OAuth

- Direct Entra OAuth 2.1 is the accepted client path.
- Native clients use the public `Tasty Agent Clients` registration.
- ChatGPT uses a pre-registered Entra client; CIMD is a conditional preview
  fallback requiring owner approval.
- Protected-resource metadata advertises the path-bound resource and
  `openid/profile/email/offline_access`.
- No token-lifetime extension is used to mask renewal defects.

## Boundaries

- Backends are untrusted: caller `Authorization` and cookies are stripped.
- The signed internal token binds destination, identity and transport decision.
- OBO never substitutes the gateway service principal for the user.
- Secrets are never recorded in this documentation, logs, tickets or chat.
