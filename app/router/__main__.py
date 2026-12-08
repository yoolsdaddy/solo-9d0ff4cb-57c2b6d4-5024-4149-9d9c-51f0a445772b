"""Entry point: ``python -m router --config /etc/router/config.yaml``."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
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

    serve_task = asyncio.create_task(router.serve())
    stop_wait = asyncio.create_task(stop.wait())
    try:
        # Whichever happens first: the termination signal, or serve() dying
        # on its own (e.g. the listen port could not be bound).
        await asyncio.wait(
            {serve_task, stop_wait}, return_when=asyncio.FIRST_COMPLETED
        )
        if serve_task.done() and not stop.is_set():
            # Propagate the startup/runtime failure instead of idling forever.
            serve_task.result()
        logging.getLogger("sni_router").info(
            "termination signal received, beginning graceful shutdown"
        )
        # Unblock serve_forever() and close the listening socket.
        serve_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await serve_task
        # Stop accepting, drop pre-read connections, drain forwarding ones
        # until they finish or the grace deadline forces them closed.
        await router.shutdown()
    finally:
        stop_wait.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await stop_wait
        # The admin endpoint stays up throughout draining so /stats (proxied
        # by the console /docs page) keeps reporting the remaining forwarding
        # connections until the very end.
        admin.close()
        with contextlib.suppress(Exception):
            await admin.wait_closed()
        logging.getLogger("sni_router").info("shutdown complete, exiting")


def main() -> None:
    parser = argparse.ArgumentParser(description="TLS SNI routing TCP forwarder")
    parser.add_argument("--config", default=None, help="YAML configuration file")
    args = parser.parse_args()
    _setup_logging()
    config = RouterConfig.load(args.config)
    logging.getLogger("sni_router").info(
        "starting with routes=%s budget=%dB hello_timeout=%ss shutdown_grace=%ss",
        config.routes,
        config.pre_read_budget_bytes,
        config.client_hello_timeout_seconds,
        config.shutdown_grace_seconds,
    )
    asyncio.run(_amain(config))


if __name__ == "__main__":
    main()
