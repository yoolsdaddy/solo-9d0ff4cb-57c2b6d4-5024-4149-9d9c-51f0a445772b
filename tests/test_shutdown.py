"""Graceful shutdown tests for the SNI router.

Covers the SIGTERM draining contract:

* no connections            -> exits promptly;
* pre-read (pending) conns  -> cancelled on shutdown, budget returned;
* half-closed forwarding    -> the side still sending can finish while the
                               other side has already sent EOF;
* grace deadline            -> surviving forwarding conns are force-closed;
* while draining            -> the listening socket refuses new connections
                               and /stats keeps exposing the remaining count.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from tests.tls_helpers import make_client_hello  # noqa: E402


# --------------------------------------------------------------- plain backend
async def _plain_backend(
    port_holder: dict,
    *,
    delay: float = 0.0,
    payload: bytes = b"",
    half_close_echo: int = 0,
    release_event: asyncio.Event | None = None,
) -> asyncio.AbstractServer:
    """TCP backend with controllable timing / half-close semantics.

    * ``delay`` seconds before it starts answering;
    * writes ``payload`` once connected (and drains it);
    * ``half_close_echo`` > 0: wait for the client's EOF, then echo that many
      bytes back — used to prove reverse-direction traffic still flows while
      the client side is half-closed. If ``release_event`` is given, the echo
      is additionally held until the test sets it (so the forwarding state can
      be observed while shutdown is already in progress).
    """

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            if half_close_echo:
                data = await reader.read()  # returns on client EOF
                if release_event is not None:
                    await release_event.wait()
                # Echo the tail so the window lands on the request body
                # rather than the replayed ClientHello at the stream head.
                writer.write(data[-half_close_echo:])
                await writer.drain()
            else:
                if delay:
                    await asyncio.sleep(delay)
                if payload:
                    writer.write(payload)
                    await writer.drain()
                else:
                    # Hold the connection open until the peer goes away.
                    await reader.read()
        except (ConnectionError, BrokenPipeError, RuntimeError):
            pass
        finally:
            with contextlib.suppress(OSError):
                writer.close()
                await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", port=0)
    port_holder["port"] = server.sockets[0].getsockname()[1]
    return server


def _router_cfg(backend_port: int, **overrides):
    from router.config import RouterConfig

    cfg = RouterConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        admin_host="127.0.0.1",
        admin_port=0,
        pre_read_budget_bytes=overrides.pop("budget", 16384),
        client_hello_timeout_seconds=overrides.pop("timeout", 5.0),
        shutdown_grace_seconds=overrides.pop("grace", 3.0),
        routes={"asset.example.com": f"127.0.0.1:{backend_port}"},
    )
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg


async def _start_router(router):
    """Run the router's own serve() so begin_shutdown() controls its socket."""
    task = asyncio.create_task(router.serve())
    # Wait until the listening socket exists and the port is known.
    deadline = asyncio.get_running_loop().time() + 2.0
    while router._server is None and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.01)
    port = router._server.sockets[0].getsockname()[1]
    return task, port


async def _stop_router_serve_task(task):
    if not task.done():
        task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def _wait_until(condition, timeout=2.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition() and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.02)
    assert condition()


# --------------------------------------------------------------------- tests
@pytest.mark.asyncio
async def test_shutdown_idle_returns_immediately():
    """No connections: begin_shutdown + wait_drained finish near instantly."""
    from router.router import SNIRouter

    holder: dict = {}
    backend = await _plain_backend(holder)
    try:
        router = SNIRouter(_router_cfg(holder["port"], grace=2.0))
        serve_task, _port = await _start_router(router)
        try:
            assert router.forwarding_count == 0
            loop = asyncio.get_running_loop()
            started = loop.time()
            await router.shutdown()
            elapsed = loop.time() - started
            assert elapsed < 0.5
            assert router.is_shutting_down
            snap = router.snapshot()
            assert snap["shutdown"]["in_progress"] is True
            assert snap["forwarding_count"] == 0
        finally:
            await _stop_router_serve_task(serve_task)
    finally:
        backend.close()
        await backend.wait_closed()


@pytest.mark.asyncio
async def test_shutdown_cancels_pending_and_releases_budget():
    """A connection stuck in the pre-read stage is dropped and its budget
    reservation returned as soon as shutdown begins."""
    from router.router import SNIRouter

    holder: dict = {}
    backend = await _plain_backend(holder)
    try:
        router = SNIRouter(_router_cfg(holder["port"], timeout=30.0, grace=2.0))
        serve_task, port = await _start_router(router)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            hello = make_client_hello("asset.example.com")
            writer.write(hello[:8])  # never completes -> stays pending
            await writer.drain()
            await _wait_until(
                lambda: router.pending_count == 1 and router.budget.used == 8
            )

            await router.begin_shutdown()

            # Pending connection torn down, budget fully returned.
            await _wait_until(lambda: router.pending_count == 0)
            assert router.budget.used == 0
            assert router.stats.closed_shutdown_pending == 1
            assert router.stats.closed_shutdown_force == 0

            # Nothing is forwarding: drain completes at once.
            await router.wait_drained()
            # The peer observes EOF (wait_closed itself can lag the FIN in
            # asyncio, so assert on the read side instead).
            data = await asyncio.wait_for(reader.read(1), 2.0)
            assert data == b""
            writer.close()
        finally:
            await _stop_router_serve_task(serve_task)
    finally:
        backend.close()
        await backend.wait_closed()


@pytest.mark.asyncio
async def test_shutdown_half_closed_connection_keeps_draining():
    """Client half-closes its send side; after shutdown starts the backend
    must still be able to deliver the queued response through the router."""
    from router.router import SNIRouter

    payload = bytes((i * 7) & 0xFF for i in range(256 * 1024))  # 256 KiB
    holder: dict = {}
    release = asyncio.Event()
    backend = await _plain_backend(
        holder, half_close_echo=len(payload), release_event=release
    )
    try:
        # Budget must hold the ClientHello plus whatever body bytes arrive
        # before the handler gets scheduled and graduates to forwarding.
        router = SNIRouter(
            _router_cfg(holder["port"], grace=5.0, budget=1 << 20)
        )
        serve_task, port = await _start_router(router)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            hello = make_client_hello("asset.example.com")
            writer.write(hello)
            await writer.drain()
            # Stream a sizable body, then half-close (EOF to backend) while
            # keeping the receive side open.
            writer.write(payload)
            await writer.drain()
            writer.write_eof()

            await _wait_until(lambda: router.forwarding_count == 1)

            # Shutdown begins while the half-closed exchange is in flight and
            # the backend is still holding its response.
            shutdown_task = asyncio.create_task(router.shutdown())
            await asyncio.sleep(0.1)
            assert router.is_shutting_down
            assert router.forwarding_count == 1

            # Now release the backend; the response must still arrive
            # untouched through the draining router. The backend's echo
            # window (half_close_echo == len(payload)) lands on the body
            # bytes at the tail of the stream.
            release.set()
            received = await asyncio.wait_for(
                reader.readexactly(len(payload)), 5.0
            )
            assert received == payload

            await asyncio.wait_for(shutdown_task, 5.0)
            assert router.forwarding_count == 0
            assert router.stats.closed_shutdown_force == 0
            writer.close()
        finally:
            await _stop_router_serve_task(serve_task)
    finally:
        backend.close()
        await backend.wait_closed()


@pytest.mark.asyncio
async def test_shutdown_force_closes_after_grace_expires():
    """A forwarding connection that never ends is closed once grace elapses,
    and shutdown completes within a bounded time."""
    from router.router import SNIRouter

    holder: dict = {}
    # Backend never answers and keeps both directions open.
    backend = await _plain_backend(holder)
    try:
        router = SNIRouter(_router_cfg(holder["port"], grace=0.5))
        serve_task, port = await _start_router(router)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(make_client_hello("asset.example.com"))
            await writer.drain()
            await _wait_until(lambda: router.forwarding_count == 1)

            loop = asyncio.get_running_loop()
            started = loop.time()
            await router.shutdown()
            elapsed = loop.time() - started
            assert router.forwarding_count == 0
            assert router.stats.closed_shutdown_force == 1
            # Bounded: grace (0.5s) + the 2s task-unwind allowance, and well
            # under typical Docker stop_grace_period values.
            assert elapsed < 3.0
            # The client observes EOF rather than a hang.
            data = await asyncio.wait_for(reader.read(1), 2.0)
            assert data == b""
            writer.close()
        finally:
            await _stop_router_serve_task(serve_task)
    finally:
        backend.close()
        await backend.wait_closed()


@pytest.mark.asyncio
async def test_shutdown_refuses_new_connections_and_reports_remaining():
    """During drain the listen socket is closed and stats expose the count."""
    from router.router import SNIRouter

    holder: dict = {}
    backend = await _plain_backend(holder)
    try:
        router = SNIRouter(_router_cfg(holder["port"], grace=3.0))
        serve_task, port = await _start_router(router)
        try:
            _reader, writer = await asyncio.open_connection(
                "127.0.0.1", port
            )
            writer.write(make_client_hello("asset.example.com"))
            await writer.drain()
            await _wait_until(lambda: router.forwarding_count == 1)

            await router.begin_shutdown()
            snap = router.snapshot()
            assert snap["shutdown"]["in_progress"] is True
            assert snap["shutdown"]["remaining_forwarding"] == 1
            assert snap["forwarding_count"] == 1

            # New inbound connections must be refused (listen socket closed).
            with pytest.raises((ConnectionRefusedError, OSError)):
                await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", port), timeout=1.0
                )

            # Unblock the lingering forwarding connection.
            writer.close()
            await router.wait_drained()
            assert router.forwarding_count == 0
        finally:
            await _stop_router_serve_task(serve_task)
    finally:
        backend.close()
        await backend.wait_closed()


@pytest.mark.asyncio
async def test_graduation_releases_preread_budget_immediately():
    """Budget bytes must be returned the moment forwarding starts, not when
    the whole connection eventually closes."""
    from router.router import SNIRouter

    holder: dict = {}
    backend = await _plain_backend(holder)
    try:
        router = SNIRouter(_router_cfg(holder["port"], grace=3.0))
        serve_task, port = await _start_router(router)
        try:
            _reader, writer = await asyncio.open_connection(
                "127.0.0.1", port
            )
            writer.write(make_client_hello("asset.example.com"))
            await writer.drain()
            await _wait_until(lambda: router.forwarding_count == 1)
            # Still connected, but the pre-read budget is already free.
            assert router.budget.used == 0
            assert router.pending_count == 0
            writer.close()
        finally:
            await _stop_router_serve_task(serve_task)
    finally:
        backend.close()
        await backend.wait_closed()
