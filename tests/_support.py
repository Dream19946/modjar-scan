"""Runtime-built, inert fixtures."""
import io
import struct
import sys
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def _chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


PNG = (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
       + _chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) + _chunk(b"IEND", b""))
GIF = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff"
       b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b")
JPEG = b"\xff\xd8\xff\xe0\x00\x04\x00\x00\xff\xda\x00\x02\x12\xff\x00\x34\xff\xd9"
# Magic and version only: not a runnable class.
FAKE_PAYLOAD = b"\xca\xfe\xba\xbe\x00\x00\x00\x41" + b"inert" * 4


def make_class(*strings: str) -> bytes:
    pool = b"".join(b"\x01" + struct.pack(">H", len(s.encode())) + s.encode() for s in strings)
    return b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 65, len(strings) + 1) + pool


def make_jar(entries: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def make_code_class(code: bytes, *strings: str) -> bytes:
    """A class with one method whose bytecode is `code`; inert and not loadable."""
    names = (*strings, "Code")
    head = make_class(*names)
    attribute = struct.pack(">HIHHI", len(names), 12 + len(code), 8, 8, len(code)) + code + b"\0" * 4
    body = struct.pack(">HHHHH", 0, 0, 0, 0, 1) + struct.pack(">HHHH", 0, 1, 1, 1)
    return head + body + attribute + b"\0\0"


ARRAY_STORES = b"\x4f" * 40 + b"\xb1"
LOADER = make_class("java/lang/ClassLoader", "defineClass", "java/net/URLClassLoader")
MANIFEST = b"Manifest-Version: 1.0\r\n\r\n"
