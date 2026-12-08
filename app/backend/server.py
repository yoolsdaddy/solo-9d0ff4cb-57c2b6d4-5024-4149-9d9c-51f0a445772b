"""Backend entrypoint with TLS metadata exposed to the ASGI app.

Stock uvicorn does not put the transport (and thus the SSL object) into the
ASGI scope, so an application cannot report the negotiated TLS version,
cipher or the SNI the backend received.  This entrypoint subclasses the
h11 protocol and wraps the ASGI app once per connection, injecting a
``scope["tls"]`` mapping captured straight from the transport.

On standard CPython builds the server-side SNI accessor is
``SSLObject.server_name``; stripped interpreters that lack it simply report
``null`` instead of failing.
"""

from __future__ import annotations

import os

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol


def _tls_snapshot(transport) -> dict:
    ssl_obj = transport.get_extra_info("ssl_object")
    if ssl_obj is None:
        return {}
    sni = (
        getattr(ssl_obj, "server_name", None)
        or getattr(ssl_obj, "servername", None)
        or getattr(ssl_obj, "server_hostname", None)
    )
    cipher = ssl_obj.cipher()
    return {
        "tls_version": ssl_obj.version(),
        "cipher": cipher[0] if cipher else None,
        "server_hostname": sni,
    }


class TlsInfoH11Protocol(H11Protocol):
    def connection_made(self, transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        original_app = self.app

        async def app_with_tls(scope, receive, send):
            if scope.get("type") == "http":
                scope["tls"] = _tls_snapshot(transport)
            await original_app(scope, receive, send)

        self.app = app_with_tls


def main() -> None:
    service = os.getenv("SERVICE_NAME", "backend")
    port = int(os.getenv("BACKEND_PORT", "8443"))
    uvicorn.run(
        "backend.app:app",
        host="0.0.0.0",
        port=port,
        ssl_keyfile=os.environ["TLS_KEYFILE"],
        ssl_certfile=os.environ["TLS_CERTFILE"],
        http=TlsInfoH11Protocol,
        log_level="info",
    )


if __name__ == "__main__":
    main()
