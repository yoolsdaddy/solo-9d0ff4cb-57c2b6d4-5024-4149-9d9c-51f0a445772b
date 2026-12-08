"""Helpers for constructing TLS ClientHello bytes in tests."""

from __future__ import annotations


def make_client_hello(
    server_name: str | None = "asset.example.com",
    record_version: bytes = b"\x03\x01",
    client_version: bytes = b"\x03\x03",
) -> bytes:
    """Return one TLS record containing a minimal ClientHello."""
    extensions = b""
    if server_name is not None:
        name = server_name.encode("ascii")
        entry = b"\x00" + len(name).to_bytes(2, "big") + name
        # Extension data = ServerNameList: 2-byte length + the entries.
        ext_data = len(entry).to_bytes(2, "big") + entry
        extensions = b"\x00\x00" + len(ext_data).to_bytes(2, "big") + ext_data

    body = (
        client_version
        + b"\x22" * 32  # random
        + b"\x00"  # session id
        + b"\x00\x02\x00\x2f"  # cipher suites
        + b"\x01\x00"  # compression
    )
    if extensions:
        body += len(extensions).to_bytes(2, "big") + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16" + record_version + len(handshake).to_bytes(2, "big") + handshake


def split_into(data: bytes, size: int) -> list[bytes]:
    return [data[i : i + size] for i in range(0, len(data), size)]
