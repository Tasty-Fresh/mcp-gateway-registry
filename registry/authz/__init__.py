"""In-application RBAC: canonical identity, local bindings, and one policy.

The package holds the pieces of the two-group authorization model that live
inside the gateway rather than in Entra:

* :mod:`registry.authz.policy` -- the single pure decision module. Both the
  auth-server (invocation) and the registry (listing, effective-permission
  views) import it, so a rule can never mean one thing at ``/validate`` and a
  different thing at the admin console.
* :mod:`registry.authz.store` -- the two local collections (``gateway_users``
  and ``user_role_bindings``) and their indexes.
* :mod:`registry.authz.service` -- small orchestration helpers shared by the
  auth-server and the registry admin API.

Role *resolution* (group -> scope, local bindings, user status) is owned by the
auth-server. The registry consumes resolved role names and reuses the policy
module; it does not maintain a second role store.
"""
