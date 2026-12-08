"""Shared FastAPI application factory for the two backends.

Each backend terminates TLS itself (the router only splices TCP bytes), so
uvicorn is started with the site's own certificate.  The service identity is
taken from the ``SERVICE_NAME`` environment variable to keep one image usable
for both the asset desk (资产台) and inspection desk (巡检台).
"""

from __future__ import annotations

import os
import platform
import socket

from fastapi import FastAPI, Request
from pydantic import BaseModel


class HandshakeInfo(BaseModel):
    service: str
    message: str
    tls_version: str | None = None
    cipher: str | None = None
    server_hostname: str | None = None  # SNI as observed by the backend
    peer: str | None = None
    host: str
    backend_host: str


def create_app() -> FastAPI:
    service = os.getenv("SERVICE_NAME", "unknown")
    display = os.getenv("SERVICE_DISPLAY", service)
    app = FastAPI(
        title=f"{display} API",
        description=f"{display}后端：TLS 在本服务完成握手，SNI 路由仅转发 TCP。",
        version="1.0.0",
    )

    @app.get("/", response_model=HandshakeInfo, tags=["demo"])
    async def root(request: Request) -> HandshakeInfo:
        # Populated by backend.server.TlsInfoHttpProtocol; absent when the
        # app is served by a plain uvicorn command without that protocol.
        tls = request.scope.get("tls", {})
        peer_info = request.scope.get("client")
        peer = f"{peer_info[0]}:{peer_info[1]}" if peer_info else None
        return HandshakeInfo(
            service=service,
            message=f"hello from {display}",
            tls_version=tls.get("tls_version"),
            cipher=tls.get("cipher"),
            server_hostname=tls.get("server_hostname"),
            peer=peer,
            host=request.headers.get("host", ""),
            backend_host=socket.gethostname(),
        )

    @app.get("/healthz", tags=["ops"])
    async def healthz() -> dict:
        return {"status": "ok", "service": service, "host": platform.node()}

    @app.get("/items/{item_id}", tags=["demo"])
    async def get_item(item_id: int) -> dict:
        return {
            "service": service,
            "item_id": item_id,
            "detail": f"{display} asset/inspection record #{item_id}",
        }

    return app


app = create_app()
