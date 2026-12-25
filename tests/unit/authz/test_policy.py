"""Policy-level tests: default-deny, per-user grants, listing cannot widen."""

from __future__ import annotations

import pytest

from registry.authz.policy import (
    Identity,
    allowed_tools,
    evaluate,
    normalize_server_name,
    resolve_server_catalogue,
    rule_allows,
)

pytestmark = pytest.mark.unit


def _rules() -> dict[str, list[dict]]:
    return {
        "gateway-consumer-freshguard-ops": [
            {
                "server": "/freshguard",
                "methods": ["initialize", "tools/list", "tools/call"],
                "tools": ["list_alerts", "get_alert"],
            }
        ],
        "gateway-consumer-logging": [
            {
                "server": "/logging",
                "methods": ["initialize", "tools/list", "tools/call"],
                "tools": ["query_logs"],
            }
        ],
        "gateway-consumer": [
            {"server": "virtual/tasty", "methods": ["initialize", "tools/list", "tools/call"], "tools": ["*"]}
        ],
    }


def test_identity_key_is_tenant_scoped():
    identity = Identity("tid-1", "oid-1")
    assert identity.key == "tid-1:oid-1"


def test_server_name_normalization_ignores_slashes():
    assert normalize_server_name("/freshguard/") == "freshguard"
    assert normalize_server_name("virtual/tasty/") == "virtual/tasty"


def test_default_deny_with_no_roles():
    decision = evaluate(_rules(), [], "tools/call", "freshguard", "list_alerts")
    assert decision.allowed is False
    assert decision.reason == "no_role"


def test_default_deny_without_matching_rule():
    decision = evaluate(_rules(), ["gateway-consumer"], "tools/call", "freshguard", "list_alerts")
    assert decision.allowed is False
    assert decision.reason == "no_matching_rule"


def test_two_users_different_tools():
    rules = _rules()
    freshguard_user = ["gateway-consumer-freshguard-ops"]
    logging_user = ["gateway-consumer-logging"]

    assert evaluate(rules, freshguard_user, "tools/call", "freshguard", "list_alerts").allowed
    assert not evaluate(rules, freshguard_user, "tools/call", "logging", "query_logs").allowed
    assert evaluate(rules, logging_user, "tools/call", "logging", "query_logs").allowed
    assert not evaluate(rules, logging_user, "tools/call", "freshguard", "list_alerts").allowed


def test_new_tool_is_denied_until_granted():
    rules = _rules()
    role = ["gateway-consumer-freshguard-ops"]
    # A tool discovered after the role was authored is not in the explicit list.
    assert not evaluate(rules, role, "tools/call", "freshguard", "delete_alert").allowed

    grants = allowed_tools(rules, role, "freshguard")
    assert {grant.tool for grant in grants} == {"list_alerts", "get_alert"}


def test_listing_cannot_widen_beyond_server_access():
    rules = _rules()
    role = ["gateway-consumer-freshguard-ops"]
    catalogue = resolve_server_catalogue(rules, role)
    assert set(catalogue.servers) == {"freshguard"}
    assert catalogue.servers["freshguard"] == {"list_alerts", "get_alert"}
    # The role has no wildcard, so listing cannot see every server.
    assert catalogue.wildcard is False


def test_virtual_reachability_only_does_not_grant_backend_tool():
    rules = _rules()
    role = ["gateway-consumer"]
    # The literal virtual rule is reachability only.
    assert evaluate(rules, role, "tools/list", "virtual/tasty").allowed
    assert evaluate(rules, role, "initialize", "virtual/tasty").allowed
    # A backend tool is a different server identity and is not granted by it.
    assert not evaluate(rules, role, "tools/call", "freshguard", "list_alerts").allowed


def test_http_verb_wildcard_split_is_preserved():
    rule = {"server": "skill/demo", "methods": ["*"], "tools": ["*"]}
    assert rule_allows(rule, "tools/list") is True
    assert rule_allows(rule, "DELETE", is_http_verb=True) is False
    http_rule = {"server": "skill/demo", "methods": ["http:*"], "tools": []}
    assert rule_allows(http_rule, "DELETE", is_http_verb=True) is True


def test_blocked_tool_is_denied_even_when_granted():
    rules = _rules()
    decision = evaluate(
        rules,
        ["gateway-consumer-freshguard-ops"],
        "tools/call",
        "freshguard",
        "list_alerts",
        blocked_tools={"list_alerts"},
    )
    assert decision.allowed is False
    assert decision.reason == "blocked_tool"
