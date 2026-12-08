"""End-to-end tests: real TLS handshakes through the SNI router."""

from __future__ import annotations

import asyncio
import os
import ssl
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from tests.tls_helpers import make_client_hello  # noqa: E402


async def _wait_budget(router, expected=0, timeout=3.0):
    """Poll until the router's finally blocks have released the budget."""
    deadline = asyncio.get_event_loop().time() + timeout
    while (
        router.budget.used != expected
        and asyncio.get_event_loop().time() < deadline
    ):
        await asyncio.sleep(0.02)
    assert router.budget.used == expected


async def _https_get(port: int, sni: str) -> tuple[str, dict, ssl.SSLObject]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", port, ssl=ctx, server_hostname=sni
    )
    ssl_obj = writer.get_extra_info("ssl_object")
    writer.write(f"GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
    await writer.drain()
    data = await reader.read()
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    head, _, body = data.partition(b"\r\n\r\n")
    return head.decode().split("\r\n")[0], body, ssl_obj


@pytest.mark.asyncio
async def test_real_handshake_routed_to_asset(router_env):
    env = await router_env()
    try:
        status, body, ssl_obj = await _https_get(
            env["router_port"], "asset.example.com"
        )
        assert status == "HTTP/1.1 200 OK"
        assert b"backend=asset" in body
        assert ssl_obj.version().startswith("TLS")
        # The backend itself terminated TLS (version + cipher visible there).
        assert env["asset_seen"]["version"].startswith("TLS")
        assert env["asset_seen"]["cipher"]
        # Routing decision was made on the parsed SNI.
        assert "127.0.0.1" in next(iter(env["router"].stats.route_hits))
        assert env["router"].stats.forwarded_total == 1
        assert env["router"].stats.route_hits  # populated
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()


@pytest.mark.asyncio
async def test_two_snis_reach_different_backends(router_env):
    env = await router_env()
    try:
        _, body_asset, _ = await _https_get(env["router_port"], "asset.example.com")
        _, body_insp, _ = await _https_get(
            env["router_port"], "inspect.example.com"
        )
        assert b"backend=asset" in body_asset
        assert b"backend=inspect" in body_insp
        # Both backends terminated real TLS handshakes themselves.
        assert env["asset_seen"]["version"].startswith("TLS")
        assert env["insp_seen"]["version"].startswith("TLS")
        assert env["router"].stats.forwarded_total == 2
        assert len(env["router"].stats.route_hits) == 2
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()


@pytest.mark.asyncio
async def test_fragmented_client_hello_one_byte_at_a_time(router_env):
    env = await router_env()
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", env["router_port"]
        )
        hello = make_client_hello("inspect.example.com")
        # Dribble the full ClientHello one byte at a time: the router must
        # keep reassembling and only select the backend on the final byte.
        for byte in hello[:-1]:
            writer.write(bytes([byte]))
            await writer.drain()
            await asyncio.sleep(0.002)
        assert env["router"].stats.forwarded_total == 0
        writer.write(bytes([hello[-1]]))
        await writer.drain()
        await asyncio.sleep(0.2)
        # The router selected the backend and graduated to forwarding.
        assert env["router"].stats.forwarded_total == 1
        assert env["router"].stats.closed_no_route == 0
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()


@pytest.mark.asyncio
async def test_client_hello_split_across_tls_records(router_env):
    env = await router_env()
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", env["router_port"]
        )
        data = make_client_hello("asset.example.com")
        handshake = data[5:]
        mid = len(handshake) // 2
        rec1 = b"\x16\x03\x01" + len(handshake[:mid]).to_bytes(2, "big") + handshake[:mid]
        rec2 = b"\x16\x03\x01" + len(handshake[mid:]).to_bytes(2, "big") + handshake[mid:]
        writer.write(rec1)
        await writer.drain()
        await asyncio.sleep(0.05)
        assert env["router"].stats.forwarded_total == 0
        writer.write(rec2)
        await writer.drain()
        await asyncio.sleep(0.2)
        assert env["router"].stats.forwarded_total == 1
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()


@pytest.mark.asyncio
async def test_unconfigured_sni_closes_connection(router_env):
    env = await router_env()
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", env["router_port"]
        )
        writer.write(make_client_hello("nope.example.net"))
        await writer.drain()
        data = await asyncio.wait_for(reader.read(1), timeout=3)
        assert data == b""  # router closed without writing anything
        assert env["router"].stats.closed_no_route == 1
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()


@pytest.mark.asyncio
async def test_slow_client_times_out_and_releases_budget(router_env):
    env = await router_env(timeout=0.5)
    try:
        before = env["router"].budget.used
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", env["router_port"]
        )
        writer.write(make_client_hello("asset.example.com")[:8])
        await writer.drain()
        await asyncio.sleep(0.15)
        assert env["router"].budget.used == before + 8
        await asyncio.sleep(0.7)
        assert env["router"].stats.closed_timeout == 1
        # Budget released after timeout-driven close.
        await _wait_budget(env["router"], before)
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()


@pytest.mark.asyncio
async def test_budget_overflow_closes_new_connections(router_env):
    env = await router_env(budget=64, timeout=5)
    try:
        writers = []
        # 64-byte budget: first connection with an 8-byte partial hello holds 8.
        for _ in range(9):
            _, w = await asyncio.open_connection(
                "127.0.0.1", env["router_port"]
            )
            try:
                w.write(make_client_hello("asset.example.com")[:8])
                await w.drain()
            except (ConnectionError, BrokenPipeError):
                w.close()
                continue
            writers.append(w)
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.2)
        stats = env["router"].snapshot()
        assert stats["pre_read_budget"]["rejected_total"] >= 1
        assert env["router"].stats.closed_budget >= 1
        # Held connections never exceeded the budget.
        assert env["router"].budget.used <= 64
        for w in writers:
            w.close()
        for w in writers:
            try:
                await w.wait_closed()
            except OSError:
                pass
        await _wait_budget(env["router"], 0)
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()


@pytest.mark.asyncio
async def test_client_gone_during_preread_is_counted(router_env):
    env = await router_env()
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", env["router_port"]
        )
        writer.write(b"\x16\x03\x01\x00\x20")  # header only, then disconnect
        await writer.drain()
        writer.close()
        await asyncio.sleep(0.2)
        assert env["router"].stats.closed_client_gone == 1
        await _wait_budget(env["router"], 0)
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()


@pytest.mark.asyncio
async def test_forwarded_connection_does_not_consume_preread_budget(router_env):
    env = await router_env()
    try:
        await _https_get(env["router_port"], "asset.example.com")
        await _https_get(env["router_port"], "inspect.example.com")
        await _wait_budget(env["router"], 0)
        assert env["router"].stats.forwarded_total == 2
        assert env["router"].stats.bytes_from_client > 0
        assert env["router"].stats.bytes_from_backend > 0
    finally:
        env["server"].close()
        env["asset_server"].close()
        env["insp_server"].close()
