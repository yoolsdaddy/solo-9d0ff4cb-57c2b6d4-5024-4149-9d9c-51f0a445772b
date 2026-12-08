"""Unit tests for the incremental TLS ClientHello / SNI parser."""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from router.tls import (  # noqa: E402
    ClientHelloReader,
    InvalidClientHello,
    parse_client_hello_sni,
)
from tests.tls_helpers import make_client_hello, split_into  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


def test_single_read_extracts_sni():
    reader = ClientHelloReader()
    assert reader.feed(make_client_hello("asset.example.com")) == "asset.example.com"
    assert reader.decided is True
    assert reader.buffered_bytes > 0


def test_no_sni_returns_empty_string():
    # The parser itself signals "complete hello, no SNI" with "".
    # The router layer treats that as an unroutable connection.
    sni = parse_client_hello_sni(b"")  # sanity: empty input -> None
    assert sni is None
    reader = ClientHelloReader()
    assert reader.feed(make_client_hello(None)) == ""
    assert reader.decided is True


def test_byte_by_byte_feeds():
    data = make_client_hello("inspect.example.com")
    reader = ClientHelloReader()
    result = None
    for byte in data[:-1]:
        result = reader.feed(bytes([byte]))
        assert result is None
    result = reader.feed(bytes([data[-1]]))
    assert result == "inspect.example.com"
    assert reader.take_record_bytes() == data


def test_arbitrary_chunk_sizes():
    data = make_client_hello("a.example.org")
    for size in (1, 2, 3, 5, 7, 13, 100, 1000):
        reader = ClientHelloReader()
        result = None
        for chunk in split_into(data, size):
            result = reader.feed(chunk)
        assert result == "a.example.org"
        assert reader.take_record_bytes() == data


def test_client_hello_split_across_two_records():
    data = make_client_hello("split.example.com")
    # Split inside the handshake fragment: two records carry the pieces.
    handshake = data[5:]
    mid = len(handshake) // 2
    part1, part2 = handshake[:mid], handshake[mid:]
    rec1 = b"\x16\x03\x01" + len(part1).to_bytes(2, "big") + part1
    rec2 = b"\x16\x03\x01" + len(part2).to_bytes(2, "big") + part2
    reader = ClientHelloReader()
    assert reader.feed(rec1) is None
    assert reader.feed(rec2) == "split.example.com"
    # Replay bytes must be exactly what the client sent.
    assert reader.take_record_bytes() == rec1 + rec2


def test_trailing_bytes_after_client_hello_are_preserved():
    data = make_client_hello("x.example.com") + b"\xde\xad\xbe\xef"
    reader = ClientHelloReader()
    assert reader.feed(data) == "x.example.com"
    assert reader.take_record_bytes() == data


def test_partial_record_header_waits():
    data = make_client_hello("y.example.com")
    reader = ClientHelloReader()
    assert reader.feed(data[:3]) is None
    assert reader.feed(data[3:]) == "y.example.com"


def test_non_handshake_record_rejected():
    reader = ClientHelloReader()
    # content type 0x17 (application data) as first record
    bad = b"\x17\x03\x03\x00\x01\x00"
    with pytest.raises(InvalidClientHello):
        reader.feed(bad)


def test_legacy_sslv2_rejected():
    reader = ClientHelloReader()
    with pytest.raises(InvalidClientHello):
        reader.feed(b"\x80\x2c\x01\x03\x01")


def test_first_handshake_message_must_be_client_hello():
    # handshake type 0x02 (server hello) wrapped in a handshake record
    body = b"\x00" * 10
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
    reader = ClientHelloReader()
    with pytest.raises(InvalidClientHello):
        reader.feed(record)


def test_oversized_record_rejected():
    reader = ClientHelloReader()
    bad = b"\x16\x03\x03\xff\xff" + b"\x00" * 10
    with pytest.raises(InvalidClientHello):
        reader.feed(bad)


def test_malformed_extension_rejected():
    # Hand-craft a ClientHello whose extension length overruns the body.
    body = (
        b"\x03\x03" + b"\x01" * 32 + b"\x00"
        + b"\x00\x02\x00\x2f" + b"\x01\x00"
        + b"\x00\x05"  # claim 5 extension bytes
        + b"\x00\x00\x00\x01"  # only 4 follow
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    reader = ClientHelloReader()
    with pytest.raises(InvalidClientHello):
        reader.feed(record)


def test_parse_helpers_on_truncated_body_return_none():
    assert parse_client_hello_sni(b"\x03\x03\x00") is None


def test_idempotent_feed_after_decision():
    reader = ClientHelloReader()
    data = make_client_hello("z.example.com")
    reader.feed(data)
    assert reader.feed(b"anything") == "z.example.com"
    assert reader.take_record_bytes() == data


def test_all_one_byte_splits_match_whole_input():
    data = make_client_hello("full.example.com")
    reader = ClientHelloReader()
    for i in range(len(data)):
        out = reader.feed(data[i : i + 1])
        if i < len(data) - 1:
            assert out is None
    assert out == "full.example.com"
    assert list(reader.take_record_bytes()) == list(data)
