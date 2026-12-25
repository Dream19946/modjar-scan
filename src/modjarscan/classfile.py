"""Minimal class file reader: constant pool strings and an opcode count. Never executes anything."""
import struct

_FIXED = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4,
          15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}


class ClassFormatError(ValueError):
    pass


def utf8_strings(data: bytes) -> list[str]:
    return _constant_pool(data)[0]


def _constant_pool(data: bytes) -> tuple[list[str], dict[int, str], int]:
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        raise ClassFormatError("not a class file")
    count = struct.unpack_from(">H", data, 8)[0]
    pos, index, strings = 10, 1, []
    by_index: dict[int, str] = {}
    while index < count:
        if pos >= len(data):
            raise ClassFormatError("truncated constant pool")
        tag = data[pos]
        pos += 1
        if tag == 1:
            if pos + 2 > len(data):
                raise ClassFormatError("truncated constant pool")
            length = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            if pos + length > len(data):
                raise ClassFormatError("truncated constant pool")
            strings.append(data[pos:pos + length].decode("utf-8", "replace"))
            by_index[index] = strings[-1]
            pos += length
        elif tag in _FIXED:
            pos += _FIXED[tag]
            if pos > len(data):
                raise ClassFormatError("truncated constant pool")
            if tag in (5, 6):
                index += 1
        else:
            raise ClassFormatError(f"unknown constant pool tag {tag}")
        index += 1
    return strings, by_index, pos


_LENGTHS = {0x10: 2, 0x11: 3, 0x12: 2, 0x13: 3, 0x14: 3, 0x84: 3, 0xA9: 2, 0xB9: 5, 0xBA: 5,
            0xBB: 3, 0xBC: 2, 0xBD: 3, 0xC0: 3, 0xC1: 3, 0xC5: 4, 0xC6: 3, 0xC7: 3, 0xC8: 5,
            0xC9: 5}
_LENGTHS.update({op: 2 for op in (*range(0x15, 0x1A), *range(0x36, 0x3B))})
_LENGTHS.update({op: 3 for op in (*range(0x99, 0xA9), *range(0xB2, 0xB9))})
_PRIMITIVE_STORES = {0x4F, 0x50, 0x54, 0x55, 0x56}  # iastore, lastore, bastore, castore, sastore


def _count_stores(code: bytes) -> int:
    pos = count = 0
    while pos < len(code):
        op = code[pos]
        count += op in _PRIMITIVE_STORES
        if op in (0xAA, 0xAB):
            base = (pos + 4) & ~3
            if op == 0xAA:
                low, high = struct.unpack_from(">ii", code, base + 4)
                step = base + 12 + 4 * (high - low + 1) - pos
            else:
                step = base + 8 + 8 * struct.unpack_from(">i", code, base + 4)[0] - pos
        elif op == 0xC4:
            step = 6 if code[pos + 1:pos + 2] == b"\x84" else 4
        else:
            step = _LENGTHS.get(op, 1)
        if step <= 0:
            raise ClassFormatError("invalid bytecode")
        pos += step
    return count


def array_stores(data: bytes) -> int:
    """Primitive array elements written one instruction at a time across all methods."""
    _, names, pos = _constant_pool(data)
    total = 0
    try:
        interfaces = struct.unpack_from(">H", data, pos + 6)[0]
        pos += 8 + 2 * interfaces
        for _ in range(2):  # fields, then methods
            members = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            for _ in range(members):
                attributes = struct.unpack_from(">H", data, pos + 6)[0]
                pos += 8
                for _ in range(attributes):
                    name, length = struct.unpack_from(">HI", data, pos)
                    pos += 6
                    if names.get(name) == "Code":
                        size = struct.unpack_from(">I", data, pos + 4)[0]
                        total += _count_stores(data[pos + 8:pos + 8 + size])
                    pos += length
    except struct.error as exc:
        raise ClassFormatError("truncated class body") from exc
    return total


def capabilities(strings: list[str]) -> set[str]:
    """API families referenced by one class, judged from its constant pool."""
    pool = set(strings)

    def has(*names):
        return any(n in pool for n in names)

    def mentions(*fragments):
        return any(f in s for s in pool for f in fragments)

    caps = set()
    reflect = mentions("java/lang/reflect/")
    if reflect:
        caps.add("reflect")
    loader_type = mentions("java/lang/ClassLoader", "java/security/SecureClassLoader",
                           "java/net/URLClassLoader", "java/lang/invoke/MethodHandles$Lookup")
    if (has("defineClass", "defineHiddenClass") and (loader_type or reflect)) \
            or mentions("java/net/URLClassLoader"):
        caps.add("loader")
    if (has("java/lang/Runtime") and has("exec")) or has("java/lang/ProcessBuilder"):
        caps.add("exec")
    if (has("java/net/URL") and has("openStream", "openConnection")) \
            or mentions("java/net/http/HttpClient", "java/net/Socket", "java/net/HttpURLConnection",
                        "javax/net/ssl/SSLSocket", "javax/net/ssl/HttpsURLConnection"):
        caps.add("net")
    if mentions("javax/crypto/"):
        caps.add("crypto")
    if mentions("java/util/Base64"):
        caps.add("base64")
    if mentions("javax/script/"):
        caps.add("script")
    if mentions("javax/imageio/") or has("getRGB") \
            or any(s.lower().endswith((".png", ".gif", ".jpg", ".jpeg")) for s in pool):
        caps.add("image")
    # Intermediary (Fabric) and official names of the Minecraft session token accessor.
    if (mentions("net/minecraft/class_320") and has("method_1674")) or \
            (mentions("net/minecraft/client/util/Session", "net/minecraft/client/session/Session",
                      "net/minecraft/client/User", "net/minecraft/util/Session")
             and has("getAccessToken", "getSessionId", "func_148254_d")):
        caps.add("session")
    return caps
