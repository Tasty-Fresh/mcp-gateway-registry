# OpenBao server configuration for the MCP Gateway VM (S03.3).
# File storage, single node, no HA. Never use `server -dev` in production:
# dev mode is in-memory, auto-unsealed and uses a fixed root token.

ui = false

# The container runs without CAP_IPC_LOCK. If the host/container runtime can
# grant IPC_LOCK and a non-zero memlock ulimit, set this to false and record
# the change. With `true`, OpenBao pages may be swapped; keep host swap off or
# encrypted for this VM. This mirrors the design's documented trade-off.
disable_mlock = true

storage "file" {
  path = "/openbao/data"
}

listener "tcp" {
  # Reachable over the compose `gw` bridge as http://openbao:8200 and on the
  # host only through the loopback-published port. TLS terminates at Caddy;
  # the vault's own listener is never published beyond loopback.
  address     = "0.0.0.0:8200"
  tls_disable = 1
}

api_addr = "http://openbao:8200"
