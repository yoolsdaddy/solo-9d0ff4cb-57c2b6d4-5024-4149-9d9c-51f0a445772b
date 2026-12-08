"""Minimal TLS 1.0–1.3 ClientHello / SNI parser (stdlib only).

The router never terminates TLS.  It only needs to find the SNI inside the
first handshake message, so this module implements just enough of RFC 5246
(handshake / record layer) and RFC 6066 (server_name extension) to do that.

Design points
-------------
* A ClientHello may be split over several TLS records and several reads.
  The :class:`ClientHelloReader` is fed raw bytes incrementally and keeps
  reassembling until it can return a decision.
* Legacy SSLv2 ClientHello (record type byte >= 0x80 without a proper TLS
  record header) is explicitly rejected rather than guessed at.
* All parsing is bounds-checked; truncated input yields ``None`` ("need more
  bytes"), structurally invalid input raises :class:`InvalidClientHello`.
"""

from __future__ import annotations

# Record layer content types (RFC 5246 §6.2.1)
CONTENT_HANDSHAKE = 0x16

# Handshake message types (RFC 5246 §7.4)
HANDSHAKE_CLIENT_HELLO = 0x01

# Extension type server_name (RFC 6066)
EXT_SERVER_NAME = 0x0000

# Name type host_name (RFC 6066)
NAME_TYPE_HOST_NAME = 0x00

# Protocol limits used as sanity caps (RFC 5246 §6.2.1 / §7.4)
MAX_RECORD_LENGTH = 2**14 + 2048
MAX_HANDSHAKE_LENGTH = 2**24 - 1

TLS_RECORD_HEADER = 5
HANDSHAKE_HEADER = 4


class InvalidClientHello(Exception):
    """The buffered bytes cannot be a valid TLS ClientHello."""


def _u16(buf: bytes, offset: int) -> int:
    return (buf[offset] << 8) | buf[offset + 1]


def _u8(buf: bytes, offset: int) -> int:
    return buf[offset]


def parse_tls_record(buf: bytes) -> tuple[int, int, int, int] | None:
    """Parse one TLS record header from the front of *buf*.

    Returns ``(content_type, version, fragment_offset, fragment_length)``
    where *fragment_offset* is the index at which the fragment starts, or
    ``None`` when the full record has not arrived yet.
    """
    if len(buf) < TLS_RECORD_HEADER:
        return None
    content_type = _u8(buf, 0)
    # Legacy SSLv2 ClientHello starts with a length byte whose high bit is
    # set (0x80..), not with a TLS content type.  We do not support it.
    if content_type != CONTENT_HANDSHAKE:
        raise InvalidClientHello(
            f"first TLS record has content type 0x{content_type:02x}, "
            "expected handshake(22); legacy SSLv2 is not supported"
        )
    version = _u16(buf, 1)
    fragment_length = _u16(buf, 3)
    if fragment_length > MAX_RECORD_LENGTH:
        raise InvalidClientHello(f"TLS record fragment too large: {fragment_length}")
    return content_type, version, TLS_RECORD_HEADER, fragment_length


def parse_handshake_header(buf: bytes) -> tuple[int, int] | None:
    """Parse a handshake header, returning ``(msg_type, body_length)``."""
    if len(buf) < HANDSHAKE_HEADER:
        return None
    msg_type = _u8(buf, 0)
    body_length = (buf[1] << 16) | (buf[2] << 8) | buf[3]
    if body_length > MAX_HANDSHAKE_LENGTH:
        raise InvalidClientHello(f"handshake message too large: {body_length}")
    return msg_type, body_length


def parse_server_name_extension(ext_data: bytes) -> str | None:
    """Extract the first host_name from a server_name extension body.

    Layout (RFC 6066): the extension data is exactly a ServerNameList, i.e.
    a 2-byte list length followed by that many ServerName bytes.
    """
    if len(ext_data) < 2:
        raise InvalidClientHello("truncated server_name extension")
    list_len = _u16(ext_data, 0)
    if list_len != len(ext_data) - 2:
        raise InvalidClientHello("server_name list length mismatch")
    pos = 2
    end = len(ext_data)
    while pos < end:
        if end - pos < 3:
            raise InvalidClientHello("truncated server name entry")
        name_type = _u8(ext_data, pos)
        name_len = _u16(ext_data, pos + 1)
        pos += 3
        if pos + name_len > end:
            raise InvalidClientHello("server name overruns extension")
        if name_type == NAME_TYPE_HOST_NAME:
            try:
                return ext_data[pos : pos + name_len].decode("ascii")
            except UnicodeDecodeError as exc:
                raise InvalidClientHello("SNI is not ASCII") from exc
        # Other name types are ignored per RFC 6066.
        pos += name_len
    return None


def parse_client_hello_sni(body: bytes) -> str | None:
    """Parse a ClientHello handshake body and return its SNI, if present."""
    pos = 0
    need = 2 + 32  # client_version + random
    if len(body) < need:
        return None
    pos += need

    # session_id
    if len(body) < pos + 1:
        return None
    session_id_len = _u8(body, pos)
    pos += 1
    if session_id_len > 32 or len(body) < pos + session_id_len:
        raise InvalidClientHello("bad session_id in ClientHello")
    pos += session_id_len

    # cipher_suites
    if len(body) < pos + 2:
        return None
    cipher_len = _u16(body, pos)
    pos += 2
    if cipher_len == 0 or cipher_len % 2 or len(body) < pos + cipher_len:
        raise InvalidClientHello("bad cipher_suites in ClientHello")
    pos += cipher_len

    # compression_methods
    if len(body) < pos + 1:
        return None
    comp_len = _u8(body, pos)
    pos += 1
    if comp_len == 0 or len(body) < pos + comp_len:
        raise InvalidClientHello("bad compression_methods in ClientHello")
    pos += comp_len

    # extensions (mandatory in TLS 1.2/1.3, absent in TLS 1.0/1.1 is legal).
    # This function only runs once the full declared handshake body is in
    # hand, so a missing extension block means "no SNI" (""), not truncation
    # (None is reserved for fixed sections that are still incomplete).
    if pos == len(body):
        return ""
    if len(body) < pos + 2:
        return None
    extensions_len = _u16(body, pos)
    pos += 2
    if len(body) < pos + extensions_len:
        return None
    ext_end = pos + extensions_len
    if extensions_len == 0:
        return ""

    while pos + 4 <= ext_end:
        ext_type = _u16(body, pos)
        ext_len = _u16(body, pos + 2)
        pos += 4
        if pos + ext_len > ext_end:
            raise InvalidClientHello("extension overruns ClientHello")
        if ext_type == EXT_SERVER_NAME:
            return parse_server_name_extension(body[pos : pos + ext_len])
        pos += ext_len
    if pos != ext_end:
        raise InvalidClientHello("malformed extension block in ClientHello")
    return ""  # complete ClientHello without a server_name extension


class ClientHelloReader:
    """Incremental reassembler that locates the SNI in a TLS ClientHello.

    Usage::

        reader = ClientHelloReader()
        sni = reader.feed(chunk)          # None until decided
        # reader.buffered_bytes -> amount currently held (for budget stats)

    ``feed`` raises :class:`InvalidClientHello` on protocol violations and
    returns the SNI string (or ``""`` for a complete ClientHello without one)
    once the first handshake message is fully reassembled.
    """

    def __init__(self) -> None:
        # Every byte ever read is kept for replay to the chosen backend;
        # record parsing advances an offset instead of consuming the buffer.
        self._record_buf = bytearray()
        self._record_pos = 0
        self._handshake_buf = bytearray()  # concatenated handshake fragments
        self._sni: str | None = None
        self._decided = False

    @property
    def buffered_bytes(self) -> int:
        return len(self._record_buf)

    @property
    def decided(self) -> bool:
        return self._decided

    @property
    def sni(self) -> str | None:
        return self._sni

    def take_record_bytes(self) -> bytes:
        """Return the raw pre-read bytes to replay to the backend."""
        return bytes(self._record_buf)

    def feed(self, chunk: bytes) -> str | None:
        if self._decided:
            return self._sni
        self._record_buf.extend(chunk)

        # Drain every complete TLS record currently in the buffer.
        while True:
            header = parse_tls_record(bytes(self._record_buf[self._record_pos :]))
            if header is None:
                return None
            _, _, frag_offset, frag_len = header
            record_end = self._record_pos + frag_offset + frag_len
            if len(self._record_buf) < record_end:
                return None  # full fragment not received yet
            fragment = bytes(
                self._record_buf[self._record_pos + frag_offset : record_end]
            )
            self._record_pos = record_end
            self._handshake_buf.extend(fragment)
            self._consume_handshake()
            if self._decided:
                return self._sni

    def _consume_handshake(self) -> str | None:
        """Process handshake message(s) accumulated from record fragments."""
        while True:
            header = parse_handshake_header(bytes(self._handshake_buf))
            if header is None:
                return None
            msg_type, body_len = header
            if msg_type != HANDSHAKE_CLIENT_HELLO:
                raise InvalidClientHello(
                    f"first handshake message is type {msg_type}, "
                    "expected ClientHello(1)"
                )
            total = HANDSHAKE_HEADER + body_len
            if len(self._handshake_buf) < total:
                return None  # ClientHello split across more records
            body = bytes(self._handshake_buf[HANDSHAKE_HEADER:total])
            sni = parse_client_hello_sni(body)
            if sni is None:
                # A fully-buffered ClientHello that parses without an SNI
                # extension yields ""; None only while fixed sections are
                # still incomplete, which cannot happen once the declared
                # handshake length has fully arrived.
                raise InvalidClientHello("truncated ClientHello body")
            del self._handshake_buf[:total]
            self._sni = sni
            self._decided = True
            return self._sni
