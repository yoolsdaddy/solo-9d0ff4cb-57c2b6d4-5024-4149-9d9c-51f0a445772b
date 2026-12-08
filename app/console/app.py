"""Demo console (演示台) for the SNI router.

A plain-HTTP FastAPI app whose /docs page drives four live experiments
against the shared HTTPS entry:

* GET /demo/handshake   - real end-to-end TLS handshake via the router
* GET /demo/slow        - hold a connection in the pre-read stage with a
                          fragmented ClientHello and show budget occupancy
* GET /demo/overflow    - exhaust the shared pre-read budget on purpose
* GET /demo/unroutable  - ClientHello with an SNI that has no route
* GET /router/stats     - proxy of the router's admin JSON
"""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import time

import httpx
from fastapi import FastAPI, HTTPException

ROUTER_HOST = os.getenv("ROUTER_HOST", "router")
ROUTER_PORT = int(os.getenv("ROUTER_PORT", "443"))
ADMIN_URL = os.getenv("ADMIN_URL", "http://router:8081")
ASSET_SNI = os.getenv("ASSET_SNI", "asset.example.com")
INSPECT_SNI = os.getenv("INSPECT_SNI", "inspect.example.com")

app = FastAPI(
    title="SNI 分流演示台",
    description=(
        "资产台与巡检台共用一个 HTTPS 入口，路由读取 TLS ClientHello 的 SNI "
        "后选择后端，TLS 握手始终由后端完成。本页可触发真实握手与预读额度实验。"
    ),
    version="1.0.0",
)


# ------------------------------------------------------------- TLS test bytes
def build_client_hello(server_name: str) -> bytes:
    """Build a minimal TLS 1.2 ClientHello carrying one SNI host_name."""
    sni_name = server_name.encode("ascii")
    entry = bytes([0]) + len(sni_name).to_bytes(2, "big") + sni_name
    # Extension data = ServerNameList (2-byte length + entries).
    ext_data = len(entry).to_bytes(2, "big") + entry
    sni_ext = (
        (0x0000).to_bytes(2, "big")
        + len(ext_data).to_bytes(2, "big")
        + ext_data
    )
    cipher_suites = b"\x00\x2f"  # TLS_RSA_WITH_AES_128_CBC_SHA (hello is never
    #                                completed by these raw-socket experiments)
    body = (
        b"\x03\x03"  # client_version TLS 1.2
        + b"\x01" * 32  # random
        + b"\x00"  # session_id length 0
        + len(cipher_suites).to_bytes(2, "big") + cipher_suites
        + b"\x01\x00"  # one compression method: null
        + len(sni_ext).to_bytes(2, "big") + sni_ext
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    return record


def build_partial_record(declared_length: int = 16000) -> tuple[bytes, bytes]:
    """Return (record header, dummy payload) for a never-completed record.

    The router accepts the 5-byte handshake record header and then buffers
    fragment bytes until the declared length is reached - which never happens
    here, letting one slow connection occupy a controllable amount of the
    shared pre-read budget.
    """
    header = b"\x16\x03\x01" + declared_length.to_bytes(2, "big")
    return header, b"\x01" * declared_length


# --------------------------------------------------------------------- helpers
async def _admin_stats() -> dict:
    async with httpx.AsyncClient(timeout=5) as client:
        resp = await client.get(f"{ADMIN_URL}/stats")
        resp.raise_for_status()
        return resp.json()


async def _open_raw() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(ROUTER_HOST, ROUTER_PORT)


# --------------------------------------------------------------------- routes
@app.get("/", tags=["overview"])
async def overview() -> dict:
    return {
        "name": "SNI 分流演示台",
        "entry": f"{ROUTER_HOST}:{ROUTER_PORT}",
        "routes": {"asset": ASSET_SNI, "inspect": INSPECT_SNI},
        "docs": "/docs",
    }


@app.get("/demo/handshake", tags=["live-demo"])
async def real_handshake(sni: str = ASSET_SNI) -> dict:
    """Open a real TLS connection through the router and call the backend."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    try:
        reader, writer = await asyncio.open_connection(
            ROUTER_HOST, ROUTER_PORT, ssl=ctx, server_hostname=sni
        )
    except (OSError, ssl.SSLError) as exc:
        raise HTTPException(502, f"TLS handshake via router failed: {exc}") from exc

    ssl_obj = writer.get_extra_info("ssl_object")
    request = (
        f"GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n"
    ).encode()
    writer.write(request)
    await writer.drain()
    response = await reader.read()
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    head, _, body = response.partition(b"\r\n\r\n")
    elapsed = round((time.monotonic() - started) * 1000, 1)
    try:
        backend = json.loads(body)
    except json.JSONDecodeError:
        backend = {"raw": body.decode(errors="replace")}
    return {
        "sni": sni,
        "elapsed_ms": elapsed,
        "client_view": {
            "negotiated_tls_version": ssl_obj.version(),
            "cipher": ssl_obj.cipher()[0] if ssl_obj.cipher() else None,
            "server_hostname": getattr(ssl_obj, "server_name", None)
            or getattr(ssl_obj, "servername", None),
        },
        "backend_view": backend,
        "response_status_line": head.split(b"\r\n", 1)[0].decode(),
    }


@app.get("/demo/slow", tags=["live-demo"])
async def slow_connection(
    hold_seconds: float = 3.0, sni: str = ASSET_SNI
) -> dict:
    """Send a ClientHello one byte at a time and hold it in the pre-read stage."""
    hold_seconds = max(0.5, min(hold_seconds, 30.0))
    hello = build_client_hello(sni)
    before = await _admin_stats()
    reader, writer = await _open_raw()
    # Send the record header plus part of the handshake body, then dribble the
    # rest: the router cannot finish SNI parsing until the final byte arrives.
    writer.write(hello[:8])
    await writer.drain()
    sent = 8
    chunk = 4
    pending_seen: list[dict] = []
    deadline = time.monotonic() + hold_seconds
    try:
        i = 8
        while i < len(hello):
            await asyncio.sleep(min(0.4, hold_seconds / max(1, len(hello) // chunk)))
            part = hello[i : i + chunk]
            writer.write(part)
            await writer.drain()
            sent += len(part)
            i += chunk
            stats = await _admin_stats()
            pending_seen.append(
                {
                    "sent_bytes": sent,
                    "budget_used": stats["pre_read_budget"]["used_bytes"],
                    "pending": stats["pending_count"],
                }
            )
            if time.monotonic() >= deadline:
                break
        # Allow one stats sample while the full hello is buffered but not yet
        # followed by anything else, then release the connection.
        await asyncio.sleep(0.2)
        after = await _admin_stats()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        await asyncio.sleep(0.1)
    released = await _admin_stats()
    return {
        "sni": sni,
        "client_hello_bytes": len(hello),
        "sent_before_close": sent,
        "budget_before": before["pre_read_budget"],
        "samples_while_pending": pending_seen,
        "stats_after_sending": {
            "budget_used": after["pre_read_budget"]["used_bytes"],
            "pending": after["pending_count"],
        },
        "budget_after_close": released["pre_read_budget"],
        "note": "连接关闭后占用的预读额度立即归还；转发中的连接不占此额度。",
    }


@app.get("/demo/overflow", tags=["live-demo"])
async def budget_overflow(
    connections: int = 10, payload_bytes: int = 6144
) -> dict:
    """Open raw connections streaming partial TLS records to fill the budget.

    Each connection sends a handshake record header that declares a large
    fragment followed by *payload_bytes* of that fragment, so a couple of
    connections exhaust a small shared pre-read budget and the next ones are
    rejected and closed by the router.
    """
    connections = max(1, min(connections, 100))
    payload_bytes = max(64, min(payload_bytes, 16000))
    before = await _admin_stats()
    header, dummy = build_partial_record()
    writers: list[asyncio.StreamWriter] = []
    accepted = 0
    rejected = 0
    errors: list[str] = []
    try:
        for i in range(connections):
            try:
                reader, writer = await asyncio.wait_for(_open_raw(), timeout=3)
            except (OSError, asyncio.TimeoutError) as exc:
                rejected += 1
                errors.append(f"conn {i}: {type(exc).__name__}")
                continue
            closed_by_router = False
            try:
                writer.write(header)
                # Stream the dummy fragment in chunks so the router charges
                # the budget incrementally, exactly like a slow real client.
                step = 1024
                sent = 0
                while sent < payload_bytes:
                    part = dummy[sent : sent + step]
                    writer.write(part)
                    await writer.drain()
                    sent += len(part)
                # One short probe: EOF means the router already closed this
                # connection (budget exhausted); a timeout means it is still
                # holding the connection open against remaining budget.
                try:
                    probe = await asyncio.wait_for(reader.read(1), timeout=0.15)
                    if probe == b"":
                        closed_by_router = True
                except asyncio.TimeoutError:
                    closed_by_router = False
            except (ConnectionError, BrokenPipeError, OSError) as exc:
                rejected += 1
                errors.append(
                    f"conn {i}: closed mid-stream ({type(exc).__name__})"
                )
                writer.close()
                continue
            if closed_by_router:
                rejected += 1
                writer.close()
                continue
            writers.append(writer)
            accepted += 1
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.3)
        during = await _admin_stats()
    finally:
        for w in writers:
            w.close()
        for w in writers:
            try:
                await w.wait_closed()
            except OSError:
                pass
        await asyncio.sleep(0.2)
    after = await _admin_stats()
    return {
        "attempted": connections,
        "payload_bytes_per_connection": payload_bytes,
        "held_open": accepted,
        "closed_by_router": rejected,
        "budget_before": before["pre_read_budget"],
        "budget_at_pressure": during["pre_read_budget"],
        "budget_after_release": after["pre_read_budget"],
        "router_rejection_counter": during["pre_read_budget"]["rejected_total"],
        "errors": errors[:5],
        "note": "超过共享预读上限的连接会被立即关闭并计入 rejected_total。",
    }


@app.get("/demo/unroutable", tags=["live-demo"])
async def unroutable_sni(sni: str = "unknown.example.net") -> dict:
    """Send a complete ClientHello whose SNI has no configured route."""
    before = await _admin_stats()
    hello = build_client_hello(sni)
    reader, writer = await _open_raw()
    writer.write(hello)
    await writer.drain()
    closed = False
    try:
        data = await asyncio.wait_for(reader.read(1), timeout=3)
        closed = data == b""
    except asyncio.TimeoutError:
        closed = False
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
    after = await _admin_stats()
    return {
        "sni": sni,
        "router_closed_connection": closed,
        "no_route_counter_before": before["counters"]["closed_no_route"],
        "no_route_counter_after": after["counters"]["closed_no_route"],
    }


@app.get("/router/stats", tags=["router"])
async def router_stats() -> dict:
    try:
        return await _admin_stats()
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"router admin unreachable: {exc}") from exc
