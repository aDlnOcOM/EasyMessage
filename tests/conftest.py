"""Small valid, dependency-free PNG fixture for profile and network tests."""

import base64
import struct
import zlib

import pytest


@pytest.fixture
def avatar_data() -> str:
    """Return a valid square RGB PNG with a deliberately tiny decoded size."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack("!I", len(data)) + kind + data + struct.pack("!I", zlib.crc32(kind + data))
        )

    rows = (b"\x00" + b"\x64\xc8\x96" * 2) * 2
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack("!IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )
    return base64.b64encode(png).decode("ascii")
