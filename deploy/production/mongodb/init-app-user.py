#!/usr/bin/env python3
"""Create or converge the least-privilege MongoDB runtime user.

Runs as a one-shot after scripts/init-mongodb-ce.py has produced a PRIMARY and
created collections/scopes. Uses the root credentials from the init env file
only; the application receives the restricted user from registry.env and
auth-server.env.

Roles granted (on the application database only):
  - readWrite : normal CRUD and index use
  - dbAdmin   : index management the application may perform at runtime
No cluster-admin role, no role on the admin database, no listDatabases /
serverStatus capability.
"""

from __future__ import annotations

import os
import sys
import time

from pymongo import MongoClient
from pymongo.errors import OperationFailure, PyMongoError

WAIT_SECONDS = int(os.getenv("MCP_APP_USER_WAIT_SECONDS", "60"))
USER_EXISTS = 51003  # Mongo: "User already exists"


def _required(name: str) -> str:
    value = os.getenv(name, "")
    if not value:
        raise SystemExit(f"{name} is required")
    return value


def main() -> int:
    host = os.getenv("DOCUMENTDB_HOST", "mongodb")
    port = int(os.getenv("DOCUMENTDB_PORT", "27017"))
    database = os.getenv("DOCUMENTDB_DATABASE", "mcp_registry")
    replica_set = os.getenv("DOCUMENTDB_REPLICA_SET", "rs0")

    root_user = _required("DOCUMENTDB_USERNAME")
    root_password = _required("DOCUMENTDB_PASSWORD")
    app_user = os.getenv("MCP_APP_DB_USERNAME", "mcp_gateway_app")
    app_password = _required("MCP_APP_DB_PASSWORD")

    if app_user == root_user:
        raise SystemExit("MCP_APP_DB_USERNAME must differ from the root user")

    roles = [
        {"role": "readWrite", "db": database},
        {"role": "dbAdmin", "db": database},
    ]

    deadline = time.monotonic() + WAIT_SECONDS
    client = MongoClient(
        host=host,
        port=port,
        username=root_user,
        password=root_password,
        authSource="admin",
        authMechanism="SCRAM-SHA-256",
        replicaSet=replica_set,
        serverSelectionTimeoutMS=5000,
        connectTimeoutMS=5000,
    )

    while True:
        try:
            client.admin.command("ping")
            break
        except PyMongoError as exc:
            if time.monotonic() >= deadline:
                print(f"MongoDB not ready for app-user provisioning: {exc}", file=sys.stderr)
                return 1
            time.sleep(2)

    admin = client.admin
    try:
        admin.command("createUser", app_user, pwd=app_password, roles=roles)
        print(f"Created least-privilege user {app_user!r} on {database!r}")
    except OperationFailure as exc:
        if exc.code != USER_EXISTS:
            raise
        # Converge password and roles on every run. updateUser is idempotent.
        admin.command("updateUser", app_user, pwd=app_password, roles=roles)
        print(f"Updated least-privilege user {app_user!r} on {database!r}")

    # Prove the credentials work and the database is reachable before the app
    # starts. Do not print the password.
    app_client = MongoClient(
        host=host,
        port=port,
        username=app_user,
        password=app_password,
        authSource="admin",
        authMechanism="SCRAM-SHA-256",
        replicaSet=replica_set,
        serverSelectionTimeoutMS=5000,
        connectTimeoutMS=5000,
    )
    try:
        app_client.admin.command("ping")
        collections = app_client[database].list_collection_names()
        print(f"Verified {app_user!r}: {len(collections)} collection(s) visible in {database!r}")
    finally:
        app_client.close()
        client.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
