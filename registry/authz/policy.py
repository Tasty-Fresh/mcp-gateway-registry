"""Single policy implementation for role-driven server/tool authorization.

This module is deliberately pure: it takes already-resolved role names and the
``server_access`` rules that belong to those roles, and returns a decision. It
does not read MongoDB, know about users, groups, or HTTP. That keeps the same
code usable from:

* the auth-server's ``/validate`` (direct ``/<server>/mcp`` and every virtual
  backend hop, which re-enters ``/validate``), and
* the registry's listing and effective-permission views.

Role *resolution* is not here. The auth-server resolves a caller's roles from
the current ``gateway_users.status``, active ``user_role_bindings``, and the
current group->scope mapping. The registry consumes the signed ``X-Scopes`` /
internal-token role list and asks this module what those roles allow.

Rule shape (reused from the native ``mcp_scopes`` documents)::

    {"server": "/freshguard", "methods": ["initialize", "tools/list", "tools/call"],
     "tools": ["list_alerts"]}

``server`` matches the registered server path with leading/trailing slashes
ignored; ``"*"`` / ``"all"`` is a cross-server wildcard. ``methods`` gates every
action except ``tools/call``; ``tools`` gates ``tools/call``. The legacy
behaviour below is preserved exactly because existing scope documents and tests
depend on it:

* ``methods: ["*"]`` / ``["all"]`` means "all MCP methods" and never grants an
  HTTP verb. A generic-proxy verb needs explicit enumeration or ``http:*``.
* ``tools: ["*"]`` / ``["all"]`` grants every tool, including tools discovered
  later. Consumer roles should use explicit tool names so a newly discovered
  tool is denied until granted.
* For ``tools/call`` the *tool* allowlist is authoritative (the historical
  evaluator did not require ``tools/call`` in ``methods``). This is preserved so
  the shared module cannot silently narrow or widen existing grants.

Agent rules (``{"agent": ..., "actions": [...]}``) are ignored here; agent
authorization has its own evaluator in the auth-server.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

WILDCARD_VALUES: frozenset[str] = frozenset(("all", "*"))
HTTP_VERB_WILDCARD: str = "http:*"

# Actions that authorize which tools may be *seen* rather than a single call.
LIST_ACTIONS: frozenset[str] = frozenset(("tools/list", "list"))


@dataclass(frozen=True)
class Identity:
    """Canonical person identity: Entra ``(tid, oid)``.

    ``tid`` and ``oid`` are the only authorization key. ``upn`` is display and
    lookup only, never an authorization input.
    """

    tenant_id: str
    object_id: str

    @property
    def key(self) -> str:
        return f"{self.tenant_id}:{self.object_id}"


@dataclass(frozen=True)
class Decision:
    """Outcome of evaluating one action against one role set.

    Attributes:
        allowed: Whether the action is allowed.
        reason: Stable machine-readable reason, e.g. ``no_role``,
            ``no_matching_rule``, ``blocked_tool``, ``allowed``.
        role: The winning role (grant source), when allowed.
        rule: The winning ``server_access`` rule, when allowed.
    """

    allowed: bool
    reason: str
    role: str | None = None
    rule: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class ToolGrant:
    """A tool that is allowed, and the role/rule that grants it."""

    tool: str
    role: str
    rule: Mapping[str, Any]


@dataclass(frozen=True)
class ServerCatalogue:
    """Resolved view of one caller's allowed servers.

    ``servers`` maps a registered server path to the tools that role set
    allows. A value of ``{"*"}`` means "all tools on this server". ``wildcard``
    is true when a role grants ``server: "*"`` / ``"all"``; callers that must
    not widen (consumer listing) should still treat it as "all" only for an
    administrative role.
    """

    servers: dict[str, set[str]] = field(default_factory=dict)
    wildcard: bool = False


def normalize_server_name(
    name: Any,
) -> str:
    """Return the canonical server key: a trimmed, slash-free string."""
    if not isinstance(name, str):
        return ""
    return name.strip().strip("/")


def server_names_match(
    rule_server: Any,
    requested_server: Any,
) -> bool:
    """Whether a rule's server name covers the requested server.

    ``"*"`` / ``"all"`` match every server. Otherwise leading and trailing
    slashes are ignored on both sides, matching the native evaluator.
    """
    normalized_rule = normalize_server_name(rule_server).lower()
    if normalized_rule in WILDCARD_VALUES:
        return True
    requested = normalize_server_name(requested_server).lower()
    if not normalized_rule or not requested:
        return False
    return normalized_rule == requested


def _method_values(
    rule: Mapping[str, Any],
) -> list[str]:
    raw = rule.get("methods")
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(item) for item in raw]
    return []


def _tool_values(
    rule: Mapping[str, Any],
) -> list[str] | None:
    """The rule's tools as a list, or None when the key is absent/not a list.

    None means "no tool allowlist", which is fail-closed for ``tools/call`` but
    does not affect non-``tools/call`` actions (those are method-gated).
    """
    raw = rule.get("tools")
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(item) for item in raw]
    return None


def method_allowed(
    rule: Mapping[str, Any],
    method: str,
    *,
    is_http_verb: bool = False,
) -> bool:
    """Whether the rule's ``methods`` gate permits ``method``.

    For an HTTP verb the MCP wildcard does NOT grant; only an explicit verb in
    the list or the distinct ``http:*`` token does, and matching is
    case-insensitive. MCP method tokens stay case-sensitive.
    """
    methods = _method_values(rule)
    if is_http_verb:
        if HTTP_VERB_WILDCARD in methods:
            return True
        wanted = str(method or "").upper()
        return any(item.upper() == wanted for item in methods)
    return method in methods or any(item in WILDCARD_VALUES for item in methods)


def tool_allowed(
    rule: Mapping[str, Any],
    tool: str | None,
) -> bool:
    """Whether the rule's ``tools`` allowlist permits ``tool``.

    A missing or non-list ``tools`` value denies every tool (fail-closed). An
    empty list also denies. ``"*"`` / ``"all"`` grant every tool.
    """
    if not tool:
        return False
    tools = _tool_values(rule)
    if tools is None:
        return False
    if any(item in WILDCARD_VALUES for item in tools):
        return True
    return str(tool) in tools


def rule_allows(
    rule: Mapping[str, Any],
    action: str,
    tool: str | None = None,
    *,
    is_http_verb: bool = False,
) -> bool:
    """Evaluate one ``server_access`` rule against one action.

    The caller has already checked the server name. This mirrors the native
    evaluator exactly:

    * HTTP verb: methods only.
    * ``tools/call`` with a tool name: the tool allowlist decides.
    * everything else: methods OR tools (native backward compatibility).
    """
    if not isinstance(rule, Mapping) or "server" not in rule:
        return False
    if is_http_verb:
        return method_allowed(rule, action, is_http_verb=True)
    if action == "tools/call" and tool:
        return tool_allowed(rule, tool)
    # Historical backward-compatibility: for every non-HTTP action the native
    # evaluator accepted either the methods list OR the requested method name
    # appearing in the tools list (``"*"``/``"all"`` included). This covers
    # transport endpoint tokens such as ``mcp`` and a ``tools/call`` body whose
    # tool name could not be read. Preserved verbatim so the shared module does
    # not narrow grants the previous evaluator allowed.
    return method_allowed(rule, action) or tool_allowed(rule, action)


def evaluate(
    scope_rules: Mapping[str, Sequence[Mapping[str, Any]]],
    roles: Sequence[str],
    action: str,
    server: str,
    tool: str | None = None,
    *,
    is_http_verb: bool = False,
    blocked_tools: set[str] | frozenset[str] | None = None,
) -> Decision:
    """Decide one call and return the winning role/rule as the grant source.

    Args:
        scope_rules: Mapping of role name -> that role's flattened
            ``server_access`` rules.
        roles: The caller's resolved roles, in priority order. The first role
            with a matching rule wins.
        action: ``initialize``, ``tools/list``, ``tools/call``, a generic verb,
            or another method token.
        server: Registered server path (no transport suffix).
        tool: Original tool name for ``tools/call``.
        is_http_verb: Set for the generic-proxy hop.
        blocked_tools: Per-server blocklist, already fetched. A blocked tool is
            denied even if a rule lists it.

    Returns:
        Decision. Default-deny: no roles -> ``no_role``; no matching rule ->
        ``no_matching_rule``; a listed but blocked tool -> ``blocked_tool``.
    """
    if not roles:
        return Decision(False, "no_role")

    blocked = blocked_tools or frozenset()
    if action == "tools/call" and tool and str(tool) in blocked:
        return Decision(False, "blocked_tool")

    for role in roles:
        for rule in scope_rules.get(role) or ():
            if not isinstance(rule, Mapping) or "server" not in rule:
                continue
            if not server_names_match(rule.get("server"), server):
                continue
            if rule_allows(rule, action, tool, is_http_verb=is_http_verb):
                return Decision(True, "allowed", role=role, rule=rule)

    return Decision(False, "no_matching_rule")


def allowed_tools(
    scope_rules: Mapping[str, Sequence[Mapping[str, Any]]],
    roles: Sequence[str],
    server: str,
    *,
    blocked_tools: set[str] | frozenset[str] | None = None,
) -> list[ToolGrant]:
    """Return every tool grant for a server, with its source.

    Wildcard tool rules are reported as a single grant whose ``tool`` is ``*``;
    callers that need a concrete tool list should expand it against the live
    catalogue. A tool listed by multiple roles is reported once, first role
    winning (matching :func:`evaluate`).
    """
    blocked = blocked_tools or frozenset()
    grants: dict[str, ToolGrant] = {}
    for role in roles:
        for rule in scope_rules.get(role) or ():
            if not isinstance(rule, Mapping) or "server" not in rule:
                continue
            if not server_names_match(rule.get("server"), server):
                continue
            tools = _tool_values(rule)
            if tools is None:
                continue
            if any(item in WILDCARD_VALUES for item in tools):
                grants.setdefault("*", ToolGrant("*", role, rule))
                continue
            for name in tools:
                if name and name not in blocked:
                    grants.setdefault(name, ToolGrant(name, role, rule))
    return list(grants.values())


def tool_denied_by_policy(
    scope_rules: Mapping[str, Sequence[Mapping[str, Any]]],
    roles: Sequence[str],
    server: str,
    tool: str,
    *,
    blocked_tools: set[str] | frozenset[str] | None = None,
) -> bool:
    """Inverse of :func:`evaluate` for ``tools/call``; useful for pruning."""
    return not evaluate(
        scope_rules,
        roles,
        "tools/call",
        server,
        tool,
        blocked_tools=blocked_tools,
    ).allowed


def resolve_server_catalogue(
    scope_rules: Mapping[str, Sequence[Mapping[str, Any]]],
    roles: Sequence[str],
) -> ServerCatalogue:
    """Compute the union of servers and per-server tool grants for roles.

    Listing must never exceed invocation, so this function uses the same rules
    as :func:`evaluate`. Per-server tool sets are sticky-wildcard (once any
    role grants ``*`` on a server it stays ``*``), mirroring the native
    resolver. Cross-server wildcard rules are reported via ``wildcard`` and do
    not fabricate a concrete server list.
    """
    servers: dict[str, set[str]] = {}
    wildcard = False
    for role in roles:
        for rule in scope_rules.get(role) or ():
            if not isinstance(rule, Mapping) or "server" not in rule:
                continue
            raw_server = rule.get("server")
            normalized = normalize_server_name(raw_server).lower()
            if normalized in WILDCARD_VALUES:
                wildcard = True
                continue
            server = normalize_server_name(raw_server)
            if not server:
                continue
            tools = _tool_values(rule)
            if tools is None:
                servers.setdefault(server, set())
                continue
            if any(item in WILDCARD_VALUES for item in tools):
                servers[server] = {"*"}
                continue
            existing = servers.get(server)
            if existing == {"*"}:
                continue
            merged = existing if existing is not None else set()
            merged.update(str(item) for item in tools)
            servers[server] = merged
    return ServerCatalogue(servers=servers, wildcard=wildcard)
