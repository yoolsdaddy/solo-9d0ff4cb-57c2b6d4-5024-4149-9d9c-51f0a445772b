"""Router configuration loading.

A YAML file is the primary source; every value can also be overridden by an
environment variable so the same image works in Docker Compose and elsewhere.

Expected YAML shape::

    listen: 0.0.0.0:443
    admin: 127.0.0.1:8081
    pre_read_budget_bytes: 1048576
    client_hello_timeout_seconds: 5
    idle_timeout_seconds: 300
    routes:
      asset.example.com: backend-asset:8443
      inspect.example.com: backend-inspect:8443
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

import yaml


@dataclass
class RouterConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 443
    admin_host: str = "127.0.0.1"
    admin_port: int = 8081
    pre_read_budget_bytes: int = 1 << 20
    client_hello_timeout_seconds: float = 5.0
    idle_timeout_seconds: float = 300.0
    # Upper bound on graceful shutdown: forwarding connections still open
    # when this elapses are closed forcibly so the process exits before the
    # container runtime sends SIGKILL.
    shutdown_grace_seconds: float = 8.0
    routes: dict[str, str] = field(default_factory=dict)

    @staticmethod
    def _split_hostport(value: str, default_port: int) -> tuple[str, int]:
        if ":" not in value:
            return value, default_port
        host, port = value.rsplit(":", 1)
        return host, int(port)

    @classmethod
    def load(cls, path: str | None = None) -> "RouterConfig":
        raw: dict = {}
        if path and os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            if not isinstance(loaded, dict):
                raise ValueError(f"config root in {path} must be a mapping")
            raw = loaded

        cfg = cls()
        if "listen" in raw:
            cfg.listen_host, cfg.listen_port = cls._split_hostport(
                str(raw["listen"]), 443
            )
        if "admin" in raw:
            cfg.admin_host, cfg.admin_port = cls._split_hostport(
                str(raw["admin"]), 8081
            )
        cfg.pre_read_budget_bytes = int(
            raw.get("pre_read_budget_bytes", cfg.pre_read_budget_bytes)
        )
        cfg.client_hello_timeout_seconds = float(
            raw.get(
                "client_hello_timeout_seconds", cfg.client_hello_timeout_seconds
            )
        )
        cfg.idle_timeout_seconds = float(
            raw.get("idle_timeout_seconds", cfg.idle_timeout_seconds)
        )
        cfg.shutdown_grace_seconds = float(
            raw.get("shutdown_grace_seconds", cfg.shutdown_grace_seconds)
        )
        routes = raw.get("routes") or {}
        if not isinstance(routes, dict):
            raise ValueError("'routes' must be a domain -> host:port mapping")
        cfg.routes = {str(k).lower(): str(v) for k, v in routes.items()}

        # Environment overrides (Compose-friendly).
        if os.getenv("ROUTER_LISTEN"):
            cfg.listen_host, cfg.listen_port = cls._split_hostport(
                os.environ["ROUTER_LISTEN"], 443
            )
        if os.getenv("ROUTER_ADMIN"):
            cfg.admin_host, cfg.admin_port = cls._split_hostport(
                os.environ["ROUTER_ADMIN"], 8081
            )
        if os.getenv("PRE_READ_BUDGET_BYTES"):
            cfg.pre_read_budget_bytes = int(os.environ["PRE_READ_BUDGET_BYTES"])
        if os.getenv("CLIENT_HELLO_TIMEOUT_SECONDS"):
            cfg.client_hello_timeout_seconds = float(
                os.environ["CLIENT_HELLO_TIMEOUT_SECONDS"]
            )
        if os.getenv("IDLE_TIMEOUT_SECONDS"):
            cfg.idle_timeout_seconds = float(os.environ["IDLE_TIMEOUT_SECONDS"])
        if os.getenv("SHUTDOWN_GRACE_SECONDS"):
            cfg.shutdown_grace_seconds = float(
                os.environ["SHUTDOWN_GRACE_SECONDS"]
            )
        if os.getenv("ROUTES_JSON"):
            import json

            extra = json.loads(os.environ["ROUTES_JSON"])
            if not isinstance(extra, dict):
                raise ValueError("ROUTES_JSON must be a JSON object")
            cfg.routes.update({str(k).lower(): str(v) for k, v in extra.items()})
        return cfg
