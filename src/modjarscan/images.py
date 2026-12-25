"""Magic sniffing and locating the real end of PNG/GIF/JPEG data."""
import struct

IMAGE_EXTENSIONS = {"png", "gif", "jpg", "jpeg"}


def sniff(data: bytes) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        # Mach-O universal binaries share this magic; their second word is a small arch count.
        if len(data) >= 8 and struct.unpack_from(">I", data, 4)[0] < 40:
            return "macho"
        return "class"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if data.startswith(b"MZ") and _looks_like_pe(data):
        return "pe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith((b"OggS", b"RIFF", b"ID3", b"fLaC")):
        return "media"
    return "other"


def _looks_like_pe(data: bytes) -> bool:
    if len(data) >= 64:
        offset = struct.unpack_from("<I", data, 60)[0]
        if data[offset:offset + 4] == b"PE\0\0":
            return True
    return b"This program cannot be run" in data[:512]


def _png_end(data: bytes) -> int | None:
    pos = 8
    while pos + 12 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4:pos + 8]
        pos += 12 + length
        if pos > len(data):
            return None
        if kind == b"IEND":
            return pos
    return None


def _skip_sub_blocks(data: bytes, pos: int) -> int | None:
    while pos < len(data):
        size = data[pos]
        pos += 1
        if size == 0:
            return pos
        pos += size
    return None


def _gif_end(data: bytes) -> int | None:
    if len(data) < 13:
        return None
    flags = data[10]
    pos = 13 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
    while pos is not None and pos < len(data):
        block = data[pos]
        if block == 0x3B:
            return pos + 1
        if block == 0x21:
            pos = _skip_sub_blocks(data, pos + 2)
        elif block == 0x2C:
            if pos + 10 > len(data):
                return None
            flags = data[pos + 9]
            pos += 10 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
            pos = _skip_sub_blocks(data, pos + 1)
        else:
            return None
    return None


def _jpeg_end(data: bytes) -> int | None:
    pos = 2
    size = len(data)
    while pos + 1 < size:
        if data[pos] != 0xFF:
            # Entropy-coded scan data: jump to the next marker prefix.
            pos = data.find(b"\xff", pos)
            if pos < 0:
                return None
            continue
        marker = data[pos + 1]
        if marker == 0xD9:
            return pos + 2
        if marker == 0xFF:
            pos += 1
        elif marker in (0x00, 0x01) or 0xD0 <= marker <= 0xD8:
            pos += 2
        else:
            if pos + 4 > size:
                return None
            pos += 2 + struct.unpack_from(">H", data, pos + 2)[0]
    return None


def image_end(data: bytes, kind: str) -> int | None:
    """Offset just past the image's own end marker, or None if it cannot be located."""
    parser = {"png": _png_end, "gif": _gif_end, "jpeg": _jpeg_end}.get(kind)
    return parser(data) if parser else None


def trailing_kind(tail: bytes) -> str:
    kind = sniff(tail)
    if kind != "other":
        return kind
    # A payload may sit behind a short marker or length prefix. Only 4-byte magics are
    # searched mid-stream; shorter ones would match random bytes.
    if b"PK\x03\x04" in tail:
        return "zip"
    pos = tail.find(b"\xca\xfe\xba\xbe\x00\x00\x00")
    if pos >= 0:
        return sniff(tail[pos:])
    return "other"
