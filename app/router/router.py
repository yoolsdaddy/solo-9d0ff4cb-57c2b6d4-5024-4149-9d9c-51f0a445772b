"""Asyncio TLS SNI router: one HTTPS entry, many TLS backends.

The router peeks at the TLS ClientHello on each inbound TCP connection,
picks a backend by SNI, replays every pre-read byte verbatim and then
spliced-forwards both directions.  It never holds a certificate and never
participates in the handshake.

Lifecycle of one connection
---------------------------
1. Accepted -> a pending entry is created and charged against the shared
   pre-read budget byte-by-byte as data arrives.
2. ClientHello reassembled (possibly across many reads / TLS records):
   SNI determines the backend.  No route / invalid bytes / timeout / budget
   overflow -> close and release the budget immediately.
3. Backend connects, all pre-read bytes are replayed, the budget is
   released and the connection graduates to plain bidirectional forwarding,
   independent of the pre-read budget from then on.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from dataclasses import dataclass, field

from .budget import BudgetExceeded, PreReadBudget
from .config import RouterConfig
from .tls import ClientHelloReader, InvalidClientHello

logger = logging.getLogger("sni_router")

# Reason strings attached to internal exceptions (surfaced in logs).
REASON_TIMEOUT = "client_hello_timeout"
REASON_CLIENT_GONE = "client_closed_during_preread"


@dataclass
class PendingConn:
    conn_id: int
    peer: str
    buffered_bytes: int
    connected_at: float
    last_read_at: float


@dataclass
class RouterStats:
    accepted_total: int = 0
    forwarded_total: int = 0
    closed_timeout: int = 0
    closed_invalid: int = 0
    closed_no_route: int = 0
    closed_budget: int = 0
    closed_backend_error: int = 0
    closed_client_gone: int = 0
    bytes_from_client: int = 0
    bytes_from_backend: int = 0
    route_hits: dict[str, int] = field(default_factory=dict)


class SNIRouter:
    def __init__(self, config: RouterConfig) -> None:
        self.config = config
        self.budget = PreReadBudget(config.pre_read_budget_bytes)
        self.stats = RouterStats()
        self._pending: dict[int, PendingConn] = {}
        self._next_id = 0
        self._server: asyncio.Server | None = None

    # ------------------------------------------------------------------ stats
    def snapshot(self) -> dict:
        return {
            "listen": f"{self.config.listen_host}:{self.config.listen_port}",
            "routes": dict(self.config.routes),
            "counters": self.stats.__dict__.copy(),
            "pre_read_budget": self.budget.snapshot(),
            "pending_connections": [
                {
                    "conn_id": c.conn_id,
                    "peer": c.peer,
                    "buffered_bytes": c.buffered_bytes,
                    "age_seconds": round(time.monotonic() - c.connected_at, 3),
                    "idle_seconds": round(time.monotonic() - c.last_read_at, 3),
                }
                for c in sorted(self._pending.values(), key=lambda c: c.conn_id)
            ],
            "pending_count": len(self._pending),
        }

    # ------------------------------------------------------------------ serve
    async def serve(self) -> None:
        self._server = await asyncio.start_server(
            self._handle,
            host=self.config.listen_host,
            port=self.config.listen_port,
        )
        addrs = ", ".join(str(sock.getsockname()) for sock in self._server.sockets)
        logger.info("SNI router listening on %s", addrs)
        async with self._server:
            await self._server.serve_forever()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.stats.accepted_total += 1
        conn_id = self._next_id
        self._next_id += 1
        peer = writer.get_extra_info("peername")
        peer_repr = f"{peer[0]}:{peer[1]}" if peer else "unknown"
        now = time.monotonic()
        pending = PendingConn(
            conn_id=conn_id,
            peer=peer_repr,
            buffered_bytes=0,
            connected_at=now,
            last_read_at=now,
        )
        self._pending[conn_id] = pending
        backend_writer: asyncio.StreamWriter | None = None
        try:
            sni, preread = await self._read_client_hello(reader, pending)

            backend = self.config.routes.get(sni.lower())
            if backend is None:
                logger.info("conn#%d no route for SNI %r", conn_id, sni)
                self.stats.closed_no_route += 1
                self._safe_close(writer)
                return
            self.stats.route_hits[backend] = (
                self.stats.route_hits.get(backend, 0) + 1
            )

            try:
                b_reader, b_writer = await asyncio.wait_for(
                    asyncio.open_connection(*self._hostport(backend)),
                    timeout=self.config.idle_timeout_seconds,
                )
            except (OSError, asyncio.TimeoutError) as exc:
                logger.warning(
                    "conn#%d backend %s unreachable: %s", conn_id, backend, exc
                )
                self.stats.closed_backend_error += 1
                self._safe_close(writer)
                return
            backend_writer = b_writer

            # Replay every pre-read byte (whole TLS records + any trailing
            # bytes that already arrived) untouched.
            b_writer.write(preread)
            await b_writer.drain()

            # Graduated: pre-read accounting ends here for this connection.
            self.stats.forwarded_total += 1
            logger.info(
                "conn#%d SNI=%s -> %s (replayed %d pre-read bytes)",
                conn_id,
                sni,
                backend,
                len(preread),
            )
            await self._forward(reader, writer, b_reader, b_writer, conn_id)
        except asyncio.TimeoutError:
            logger.info("conn#%d ClientHello timeout", conn_id)
            self.stats.closed_timeout += 1
            self._safe_close(writer)
        except InvalidClientHello as exc:
            logger.info("conn#%d invalid ClientHello: %s", conn_id, exc)
            self.stats.closed_invalid += 1
            self._safe_close(writer)
        except BudgetExceeded as exc:
            logger.info("conn#%d %s", conn_id, exc)
            self.stats.closed_budget += 1
            self._safe_close(writer)
        except (ConnectionError, EOFError):
            self.stats.closed_client_gone += 1
            self._safe_close(writer)
        except Exception:  # pragma: no cover - defensive catch-all
            logger.exception("conn#%d unexpected error", conn_id)
            self._safe_close(writer)
        finally:
            self._pending.pop(conn_id, None)
            # Release whatever was actually charged, including on error paths
            # where the local 'charged' assignment was never reached.
            if pending.buffered_bytes:
                await self.budget.release(pending.buffered_bytes)
            if backend_writer is not None:
                self._safe_close(backend_writer)
            self._safe_close(writer)

    async def _read_client_hello(
        self, reader: asyncio.StreamReader, pending: PendingConn
    ) -> tuple[str, bytes]:
        """Read until a full ClientHello yields an SNI.

        Raises TimeoutError on the per-connection deadline, BudgetExceeded
        when the shared pre-read limit is hit, InvalidClientHello on bad
        bytes and EOFError if the client disappears first.
        """
        hello = ClientHelloReader()
        deadline = asyncio.get_event_loop().time()
        deadline += self.config.client_hello_timeout_seconds
        while True:
            remaining = deadline - asyncio.get_event_loop().time()
            if remaining <= 0:
                raise asyncio.TimeoutError(REASON_TIMEOUT)
            chunk = await asyncio.wait_for(reader.read(65536), timeout=remaining)
            if not chunk:
                raise EOFError(REASON_CLIENT_GONE)
            pending.last_read_at = time.monotonic()

            # Charge the real bytes against the shared budget before parsing.
            await self.budget.reserve(len(chunk))
            pending.buffered_bytes += len(chunk)

            sni = hello.feed(chunk)
            if sni is not None:
                if not sni:
                    # Complete ClientHello without an SNI extension: nothing
                    # to route on, treat like an unconfigured domain.
                    raise InvalidClientHello("ClientHello contains no SNI")
                return sni, hello.take_record_bytes()

    async def _forward(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        b_reader: asyncio.StreamReader,
        b_writer: asyncio.StreamWriter,
        conn_id: int,
    ) -> None:
        async def pipe(
            src: asyncio.StreamReader,
            dst: asyncio.StreamWriter,
            direction: str,
        ) -> None:
            try:
                while True:
                    chunk = await src.read(65536)
                    if not chunk:
                        break
                    dst.write(chunk)
                    # Backpressure: slow peer applies naturally via drain().
                    await dst.drain()
                    if direction == "c2b":
                        self.stats.bytes_from_client += len(chunk)
                    else:
                        self.stats.bytes_from_backend += len(chunk)
            finally:
                # Half-close: signal EOF downstream but leave the reverse
                # direction running until the other task finishes too.
                # SSL transports reject write_eof and half-open peers may
                # already be gone; either way this must not kill the task.
                with contextlib.suppress(
                    NotImplementedError, OSError, RuntimeError
                ):
                    dst.write_eof()

        task_c2b = asyncio.create_task(pipe(c_reader, b_writer, "c2b"))
        task_b2c = asyncio.create_task(pipe(b_reader, c_writer, "b2c"))
        try:
            await asyncio.gather(task_c2b, task_b2c)
        except Exception:
            task_c2b.cancel()
            task_b2c.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.gather(task_c2b, task_b2c, return_exceptions=True)
            raise
        logger.debug("conn#%d forwarding ended", conn_id)

    @staticmethod
    def _hostport(value: str) -> tuple[str, int]:
        host, port = value.rsplit(":", 1)
        return host, int(port)

    @staticmethod
    def _safe_close(writer: asyncio.StreamWriter | None) -> None:
        if writer is None:
            return
        with contextlib.suppress(Exception):
            writer.close()
