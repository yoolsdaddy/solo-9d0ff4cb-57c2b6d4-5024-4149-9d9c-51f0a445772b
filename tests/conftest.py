"""Pytest fixtures: ephemeral TLS backends and a real SNIRouter instance."""

from __future__ import annotations

import asyncio
import datetime
import os
import ssl
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from router.config import RouterConfig  # noqa: E402
from router.router import SNIRouter  # noqa: E402


def _make_self_signed(cert_dir: str, common_name: str) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(cert_dir, f"{common_name}.crt")
    key_path = os.path.join(cert_dir, f"{common_name}.key")
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as fh:
        fh.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


async def _tls_backend(
    cert_path: str, key_path: str, label: str, seen_sni: dict
) -> asyncio.AbstractServer:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        ssl_obj = writer.get_extra_info("ssl_object")
        # Standard CPython exposes server_name (SSLObject) / servername
        # (SSLSocket); some stripped builds have neither server-side accessor.
        seen_sni["sni"] = (
            getattr(ssl_obj, "server_name", None)
            or getattr(ssl_obj, "servername", None)
            or getattr(ssl_obj, "server_hostname", None)
        )
        seen_sni["version"] = ssl_obj.version()
        seen_sni["cipher"] = ssl_obj.cipher()[0] if ssl_obj.cipher() else None
        data = await reader.read(4096)
        payload = f"backend={label};".encode()
        body = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: " + str(len(payload)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + payload
        )
        writer.write(body)
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        _ = data

    return await asyncio.start_server(handle, "127.0.0.1", port=0, ssl=ctx)


@pytest.fixture()
def router_env(tmp_path):
    """Start two TLS backends plus the router on ephemeral ports."""
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    asset_cert, asset_key = _make_self_signed(str(cert_dir), "asset.example.com")
    insp_cert, insp_key = _make_self_signed(str(cert_dir), "inspect.example.com")

    async def build(budget: int = 16384, timeout: float = 2.0):
        asset_sni: dict = {}
        insp_sni: dict = {}
        asset_server = await _tls_backend(
            asset_cert, asset_key, "asset", asset_sni
        )
        insp_server = await _tls_backend(insp_cert, insp_key, "inspect", insp_sni)
        asset_port = asset_server.sockets[0].getsockname()[1]
        insp_port = insp_server.sockets[0].getsockname()[1]

        cfg = RouterConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            admin_host="127.0.0.1",
            admin_port=0,
            pre_read_budget_bytes=budget,
            client_hello_timeout_seconds=timeout,
            routes={
                "asset.example.com": f"127.0.0.1:{asset_port}",
                "inspect.example.com": f"127.0.0.1:{insp_port}",
            },
        )
        router = SNIRouter(cfg)
        server = await asyncio.start_server(
            router._handle, "127.0.0.1", 0
        )
        router_port = server.sockets[0].getsockname()[1]

        env = {
            "router": router,
            "server": server,
            "asset_server": asset_server,
            "insp_server": insp_server,
            "router_port": router_port,
            "asset_seen": asset_sni,
            "insp_seen": insp_sni,
        }
        return env

    yield build

    # Servers are closed explicitly inside tests via the teardown helper.
