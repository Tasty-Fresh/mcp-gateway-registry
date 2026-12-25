---
title: MCP Gateway
service_id: mcp-gateway
dependencies:
  - target: entra-id
    phase: [runtime, management]
    purpose: Workforce authentication, group claims and backend OBO.
    required: mandatory
    impact: critical
    impact_timing: immediate
    consequence: Consumers and administrators cannot authenticate; backend OBO fails.
  - target: mongodb
    phase: [runtime, recovery]
    purpose: Registry, RBAC, audit and session state.
    required: mandatory
    impact: critical
    impact_timing: immediate
    consequence: The control plane and consumer endpoint cannot serve requests.
  - target: openbao
    phase: [runtime, recovery]
    purpose: Backend egress credentials and rotation.
    required: mandatory
    impact: blocking
    impact_timing: on-demand
    consequence: Backends requiring stored credentials cannot be invoked.
  - target: openai-secure-tunnel
    phase: [runtime]
    purpose: Private ChatGPT connectivity to the consumer endpoint.
    required: conditional
    condition: ChatGPT access is required.
    impact: degraded
    impact_timing: immediate
    consequence: ChatGPT cannot reach the gateway; other MCP clients are unaffected.
  - target: yadro
    phase: [provisioning, maintenance, recovery]
    purpose: VM lifecycle, networking, firewall and credential contracts.
    required: mandatory
    impact: blocking
    impact_timing: delayed
    consequence: Production provisioning and recovery depend on Yadro procedures.
---

# MCP Gateway

Status: **Accepted architecture; S03.3 implementation validated locally, not
deployed to production.**

The MCP Gateway provides one governed MCP endpoint for internal tools. It
authenticates workforce users with Microsoft Entra, applies granular
in-application permissions, aggregates registered MCP backends, and resolves
backend credentials without exposing them to clients.

## Purpose

- Give consumers one stable MCP endpoint with a per-user effective tool
  catalogue, instead of one credential and configuration per backend.
- Let administrators manage registered MCPs, virtual membership, roles and
  effective access from one control plane.
- Support no-auth, Basic, static bearer and Entra OBO backends behind a uniform
  authorization and credential boundary.
- Keep developer-only MCP configurations possible without making them the
  production integration path.

## Key properties

- **Identity:** Entra is the only workforce identity authority. Two groups:
  administrators and consumers.
- **Authorization:** native gateway scopes (`mcp_scopes`) plus per-user role
  bindings; default-deny; server-, method- and tool-level rules.
- **Consumer endpoint:** `https://mcpgate.tastytrucks.com.au/virtual/tasty/mcp`.
- **Backends:** no-auth, Basic, static bearer/PAT, per-user OAuth and Entra OBO.
- **Transport:** HTTPS; OpenAI Secure Tunnel for private ChatGPT connectivity.
- **State:** application-local MongoDB replica set and OpenBao; clean production
  state, no migration from the legacy trial.

## Documentation map

- [Architecture](architecture.md) — components, request paths, trust boundaries.
- [Security and access](security-and-access.md) — Entra, RBAC, token custody.
- [Operations](operations.md) — deployment, backup, recovery, dependencies.
- [Validation](validation.md) — what is implemented, tested and still deferred.

## Boundaries

This documentation describes the accepted Tasty Fresh deployment. It does not
describe upstream defaults, the retired Kubernetes trial, or an Atlas
registration. Production configuration remains authoritative in the deployment
repository and credential values remain in the designated credential authority.
