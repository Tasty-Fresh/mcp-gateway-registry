# Least-privilege policy for the registry's OpenBao AppRole.
#
# The application stores per-user egress credentials under the KV v2 prefix
# `secret/data/mcp/...` (default SECRETS_MANAGER_PATH_PREFIX=mcp/egress). It
# needs CRUD on that subtree and list on its metadata. It has no access to
# sys/, auth/, identity/, other mounts, or any path outside mcp/.
#
# KV v2 splits data and metadata: reads/writes/deletes go to secret/data/*,
# list and metadata inspection go to secret/metadata/*.

path "secret/data/mcp/*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "secret/metadata/mcp/*" {
  capabilities = ["read", "list"]
}

# The application does not undelete or destroy versions. Do not grant it.
