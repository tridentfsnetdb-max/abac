"""Local PostgreSQL configuration for managed ABAC execution."""

import os
import stat
from dataclasses import dataclass


@dataclass(frozen=True)
class PostgresConfig:
    """One local database and runtime own the configured agent login.

    Provision the identity socket parent so the PostgreSQL OS user can traverse
    it and connect to a group-readable socket. Use normal libpq authentication.
    """

    database: str
    socket_dir: str
    identity_socket_path: str
    postgres_uid: int
    port: int = 5432
    user: str = "agent"

    def __post_init__(self):
        for name in ("database", "user"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip() or "\x00" in value:
                raise ValueError(f"{name} must be a non-empty string without NUL")
        for name in ("socket_dir", "identity_socket_path"):
            value = getattr(self, name)
            if not isinstance(value, str) or not os.path.isabs(value) or "\x00" in value:
                raise ValueError(f"{name} must be an absolute path without NUL")
        if type(self.postgres_uid) is not int or self.postgres_uid < 0:
            raise ValueError("postgres_uid must be a non-negative integer")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        if len(os.fsencode(self.identity_socket_path)) >= 108:
            raise ValueError("identity_socket_path exceeds the Linux Unix socket path limit")

    @property
    def database_socket(self):
        return os.path.join(self.socket_dir, f".s.PGSQL.{self.port}")

    def validate_runtime(self):
        if not stat.S_ISSOCK(os.lstat(self.database_socket).st_mode):
            raise ValueError("configured PostgreSQL path must be a Unix socket")
        if not os.path.isdir(os.path.dirname(self.identity_socket_path)):
            raise ValueError("identity socket parent must be provisioned before runtime startup")
        if os.path.lexists(self.identity_socket_path):
            raise ValueError("identity socket already exists; only one runtime may own it")

    def connection_environment(self):
        return {"PGHOST": "/run/abac/postgres", "PGHOSTADDR": "",
                "PGPORT": str(self.port), "PGDATABASE": self.database,
                "PGUSER": self.user, "PGSSLMODE": "disable"}
