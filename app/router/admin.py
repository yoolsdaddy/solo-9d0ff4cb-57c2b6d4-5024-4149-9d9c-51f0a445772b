"""Tiny stdlib-only HTTP admin endpoint for router introspection.

Bound to a separate, compose-internal port (default 127.0.0.1:8081).  It
serves JSON only and exists so the demo console can show the shared
pre-read budget and pending slow connections in real time.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from http import HTTPStatus

from .router import SNIRouter

logger = logging.getLogger("sni_router.admin")


class _AdminHandler:
    def __init__(self, router: SNIRouter) -> None:
        self.router = router

    async def __call__(self, reader, writer) -> None:
        try:
            request_line = await reader.readline()
            if not request_line:
                writer.close()
                return
            try:
                method, target, _ = request_line.decode("ascii").split(" ", 2)
            except ValueError:
                await self._respond(writer, HTTPStatus.BAD_REQUEST, {"error": "bad request"})
                return
            # Drain remaining headers (no request bodies are supported).
            while True:
                line = await reader.readline()
                if line in (b"\r\n", b"\n", b""):
                    break

            if method != "GET":
                await self._respond(writer, HTTPStatus.METHOD_NOT_ALLOWED, {"error": "GET only"})
                return
            if target.rstrip("/") in ("/healthz",):
                await self._respond(writer, HTTPStatus.OK, {"status": "ok"})
            elif target.rstrip("/") in ("/stats", "/status"):
                await self._respond(writer, HTTPStatus.OK, self.router.snapshot())
            else:
                await self._respond(writer, HTTPStatus.NOT_FOUND, {"error": "not found"})
        except Exception:  # pragma: no cover - defensive
            logger.exception("admin request failed")
            with contextlib.suppress(Exception):
                writer.close()
        finally:
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    @staticmethod
    async def _respond(writer, status: HTTPStatus, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        writer.write(
            b"HTTP/1.1 %d %s\r\n"
            b"Content-Type: application/json; charset=utf-8\r\n"
            b"Content-Length: %d\r\n"
            b"Connection: close\r\n\r\n" % (status.value, status.phrase.encode(), len(body))
        )
        writer.write(body)
        await writer.drain()
        writer.close()


async def start_admin_server(router: SNIRouter, host: str, port: int):
    server = await asyncio.start_server(_AdminHandler(router), host=host, port=port)
    addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets)
    logger.info("admin endpoint listening on %s", addrs)
    return server
