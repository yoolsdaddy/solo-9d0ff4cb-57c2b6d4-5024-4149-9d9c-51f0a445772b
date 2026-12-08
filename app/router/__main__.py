"""Entry point: ``python -m router --config /etc/router/config.yaml``."""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal

from .admin import start_admin_server
from .config import RouterConfig
from .router import SNIRouter


def _setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


async def _amain(config: RouterConfig) -> None:
    router = SNIRouter(config)
    admin = await start_admin_server(
        router, config.admin_host, config.admin_port
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # pragma: no cover - Windows
            pass
    try:
        await asyncio.gather(router.serve(), stop.wait())
    finally:
        admin.close()
        await admin.wait_closed()


def main() -> None:
    parser = argparse.ArgumentParser(description="TLS SNI routing TCP forwarder")
    parser.add_argument("--config", default=None, help="YAML configuration file")
    args = parser.parse_args()
    _setup_logging()
    config = RouterConfig.load(args.config)
    logging.getLogger("sni_router").info(
        "starting with routes=%s budget=%dB hello_timeout=%ss",
        config.routes,
        config.pre_read_budget_bytes,
        config.client_hello_timeout_seconds,
    )
    asyncio.run(_amain(config))


if __name__ == "__main__":
    main()
