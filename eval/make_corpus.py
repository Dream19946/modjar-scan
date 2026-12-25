"""Builds the inert evaluation corpus under eval/corpus/ at run time.

Every "malicious" file only carries static indicators: the classes fill an array and return,
payloads are headers plus zero padding, addresses are placeholders. Nothing here works as malware.
"""
import io
import json
import struct
import sys
import zipfile
import zlib
from pathlib import Path

CORPUS = Path(__file__).resolve().parent / "corpus"


def _chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png(size: int = 16) -> bytes:
    rows = b"".join(b"\0" + b"".join(bytes((x * 13 % 256, y * 11 % 256, 90)) for x in range(size))
                    for y in range(size))
    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", header)
            + _chunk(b"IDAT", zlib.compress(rows)) + _chunk(b"IEND", b""))


def jpeg() -> bytes:
    """8x8 baseline grayscale: one quantisation table and one-code Huffman tables."""
    def segment(marker: int, body: bytes) -> bytes:
        return bytes((0xFF, marker)) + struct.pack(">H", len(body) + 2) + body

    huffman = bytes((1,)) + bytes(15) + b"\x00"
    return (b"\xff\xd8"
            + segment(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0")
            + segment(0xDB, b"\0" + bytes((16,)) * 64)
            + segment(0xC0, b"\x08\0\x08\0\x08\x01\x01\x11\0")
            + segment(0xC4, b"\x00" + huffman)
            + segment(0xC4, b"\x10" + huffman)
            + segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
            + b"\x3f\xff\xd9")


class Pool:
    def __init__(self):
        self.items: list[bytes] = []
        self.seen: dict[bytes, int] = {}

    def _add(self, item: bytes) -> int:
        if item not in self.seen:
            self.items.append(item)
            self.seen[item] = len(self.items)
        return self.seen[item]

    def utf8(self, text: str) -> int:
        raw = text.encode()
        return self._add(b"\x01" + struct.pack(">H", len(raw)) + raw)

    def cls(self, name: str) -> int:
        return self._add(b"\x07" + struct.pack(">H", self.utf8(name)))

    def string(self, text: str) -> int:
        return self._add(b"\x08" + struct.pack(">H", self.utf8(text)))

    def method(self, owner: str, name: str, descriptor: str) -> int:
        pair = self._add(b"\x0c" + struct.pack(">HH", self.utf8(name), self.utf8(descriptor)))
        return self._add(b"\x0a" + struct.pack(">HH", self.cls(owner), pair))


def java_class(name: str, refs=(), strings=(), table: int = 0, store_op: int = 0x54) -> bytes:
    """A class with one static method that fills a zeroed array of `table` elements and returns.

    `refs` only populate the constant pool; no instruction ever invokes them.
    """
    pool = Pool()
    this, parent = pool.cls(name), pool.cls("java/lang/Object")
    for ref in refs:
        pool.method(*ref)
    for text in strings:
        pool.string(text)

    code = b""
    if table:
        array_type = 8 if store_op == 0x54 else 10  # byte[] or int[]
        code = b"\x11" + struct.pack(">H", table) + bytes((0xBC, array_type, 0x4B))
        for index in range(table):
            code += b"\x2a\x11" + struct.pack(">H", index) + b"\x03" + bytes((store_op,))
    code += b"\xb1"

    method_name, method_type, code_name = pool.utf8("tick"), pool.utf8("()V"), pool.utf8("Code")
    body = struct.pack(">HHI", 3, 1, len(code)) + code + struct.pack(">HH", 0, 0)
    return (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 61, len(pool.items) + 1)
            + b"".join(pool.items)
            + struct.pack(">HHHHH", 0x21, this, parent, 0, 0)
            + struct.pack(">HHHHH", 1, 9, method_name, method_type, 1)
            + struct.pack(">HI", code_name, len(body)) + body
            + struct.pack(">H", 0))


def jar(entries: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def fabric_meta(mod_id: str, **extra) -> bytes:
    return json.dumps({"schemaVersion": 1, "id": mod_id, "version": "2.3.1",
                       "name": mod_id.replace("_", " ").title(), **extra}, indent=2).encode()


def manifest(**attrs) -> bytes:
    lines = ["Manifest-Version: 1.0"] + [f"{k.replace('_', '-')}: {v}" for k, v in attrs.items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


# Version 61 header followed by zeros: sniffs as a class, holds no code.
CLASS_STUB = b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + bytes(1800)
# DOS and PE signatures only: no sections, no entry point.
PE_STUB = b"MZ" + bytes(58) + struct.pack("<I", 0x80) + bytes(64) + b"PE\0\0" + bytes(380)
EMPTY_JAR = jar({"META-INF/MANIFEST.MF": manifest()})
# The token is deliberately too short and literal to be a real webhook.
FAKE_WEBHOOK = "https://discord.com/api/webhooks/000000/EXAMPLE_NOT_REAL"

LOADER_REFS = (
    ("java/net/URLClassLoader", "<init>", "([Ljava/net/URL;)V"),
    ("java/lang/ClassLoader", "defineClass", "(Ljava/lang/String;[BII)Ljava/lang/Class;"),
)
FETCH_REFS = (
    ("java/net/URL", "openStream", "()Ljava/io/InputStream;"),
    ("java/lang/ClassLoader", "defineClass", "(Ljava/lang/String;[BII)Ljava/lang/Class;"),
)
REFLECT_REFS = (
    ("java/lang/reflect/Method", "invoke",
     "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"),
    ("java/lang/Class", "getDeclaredMethod",
     "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"),
)


def malicious() -> dict[str, dict]:
    loader = java_class("dev/sample/hud/RenderHook", LOADER_REFS, table=192)
    fetcher = java_class("dev/sample/sync/CloudSync", FETCH_REFS, table=144)
    return {
        "png_appended_class": {
            "fabric.mod.json": fabric_meta("brighter_sky", icon="assets/brighter_sky/icon.png"),
            "assets/brighter_sky/icon.png": png(32) + CLASS_STUB,
        },
        "jpeg_appended_zip": {
            "fabric.mod.json": fabric_meta("menu_wallpaper"),
            "assets/menu_wallpaper/backdrop.jpg": jpeg() + EMPTY_JAR,
        },
        "ext_mismatch_pe": {
            "fabric.mod.json": fabric_meta("fps_helper"),
            "assets/logo.png": PE_STUB,
        },
        "reflective_loader_class": {
            "fabric.mod.json": fabric_meta("hud_tweaks"),
            "dev/sample/hud/RenderHook.class": loader,
        },
        "fetch_and_load_class": {
            "fabric.mod.json": fabric_meta("cloud_waypoints"),
            "dev/sample/sync/CloudSync.class": fetcher,
        },
        "javaagent_manifest": {
            "META-INF/MANIFEST.MF": manifest(Premain_Class="dev.sample.boot.Attach",
                                             Can_Retransform_Classes="true"),
            "dev/sample/boot/Attach.class": java_class("dev/sample/boot/Attach"),
            "extra/runtime-support.jar": EMPTY_JAR,
        },
        "credstealer_text": {
            "fabric.mod.json": fabric_meta("inventory_sorter"),
            "assets/inventory_sorter/paths.txt":
                f"Login Data\n.ROBLOSECURITY\n{FAKE_WEBHOOK}\n".encode(),
        },
        "combo_stego_loader": {
            "fabric.mod.json": fabric_meta("particle_plus"),
            "assets/particle_plus/icon.png": png(24) + CLASS_STUB,
            "dev/sample/hud/RenderHook.class": loader,
        },
        "combo_agent_fetch": {
            "META-INF/MANIFEST.MF": manifest(Premain_Class="dev.sample.boot.Attach"),
            "dev/sample/boot/Attach.class": java_class("dev/sample/boot/Attach"),
            "dev/sample/sync/CloudSync.class": fetcher,
        },
    }


def benign() -> dict[str, dict]:
    plain = java_class("org/example/mod/ExampleMod")
    return {
        "reflection_only": {
            "fabric.mod.json": fabric_meta("compat_bridge"),
            "org/example/mod/Compat.class": java_class("org/example/mod/Compat", REFLECT_REFS),
        },
        "update_checker": {
            "fabric.mod.json": fabric_meta("map_markers"),
            "org/example/mod/UpdateCheck.class": java_class(
                "org/example/mod/UpdateCheck",
                (("java/net/URL", "openStream", "()Ljava/io/InputStream;"),),
                ("https://updates.example.org/map_markers/latest.json",)),
        },
        "real_png_icon": {
            "fabric.mod.json": fabric_meta("clean_icon", icon="assets/clean_icon/icon.png"),
            "assets/clean_icon/icon.png": png(64),
            "org/example/mod/ExampleMod.class": plain,
        },
        "config_with_url": {
            "fabric.mod.json": fabric_meta(
                "tooltip_info", contact={"homepage": "https://example.org/tooltip-info"}),
            "tooltip_info.config.json":
                json.dumps({"wiki": "https://wiki.example.org/tooltips", "enabled": True}).encode(),
        },
        "vanilla_like": {
            "META-INF/MANIFEST.MF": manifest(),
            "fabric.mod.json": fabric_meta("copper_tools"),
            "assets/copper_tools/lang/en_us.json":
                json.dumps({"item.copper_tools.pickaxe": "Copper Pickaxe"}).encode(),
            "assets/copper_tools/textures/item/pickaxe.png": png(16),
            "org/example/mod/ExampleMod.class": plain,
            "org/example/mod/Items.class": java_class("org/example/mod/Items"),
        },
        # Harder probes: ordinary mod behaviour that resembles the traits above.
        "hard_lookup_table": {
            "fabric.mod.json": fabric_meta("fancy_noise"),
            "org/example/mod/Noise.class": java_class(
                "org/example/mod/Noise", REFLECT_REFS, table=256, store_op=0x4F),
        },
        "hard_addon_loader": {
            "fabric.mod.json": fabric_meta("addon_api"),
            "org/example/mod/Addons.class": java_class("org/example/mod/Addons", LOADER_REFS),
            "org/example/mod/Palette.class": java_class(
                "org/example/mod/Palette", table=128, store_op=0x4F),
        },
        "hard_script_engine_loader": {
            "fabric.mod.json": fabric_meta("expression_hud"),
            "org/example/mod/Compiler.class": java_class(
                "org/example/mod/Compiler", LOADER_REFS, table=64),
        },
        "hard_discord_bridge": {
            "fabric.mod.json": fabric_meta("chat_bridge"),
            "chat_bridge.example.json": json.dumps(
                {"webhook": "https://discord.com/api/webhooks/<id>/<token>"}).encode(),
            "org/example/mod/Bridge.class": java_class(
                "org/example/mod/Bridge",
                (("java/net/URL", "openConnection", "()Ljava/net/URLConnection;"),)),
        },
        "hard_bundled_library": {
            "fabric.mod.json": fabric_meta("uses_library",
                                           jars=[{"file": "META-INF/jars/tinylib-1.0.jar"}]),
            "META-INF/jars/tinylib-1.0.jar": EMPTY_JAR,
            "org/example/mod/ExampleMod.class": plain,
        },
    }


def build() -> list[str]:
    """Write the corpus and return notes about files that could not be written or read back.

    benign_real/ is never touched.
    """
    notes = []
    for label, samples in (("malicious", malicious()), ("benign", benign())):
        folder = CORPUS / label
        folder.mkdir(parents=True, exist_ok=True)
        for old in folder.glob("*.jar"):
            old.unlink()
        for name, entries in samples.items():
            target, data = folder / f"{name}.jar", jar(entries)
            try:
                target.write_bytes(data)
                if target.read_bytes() != data:
                    notes.append(f"{label}/{target.name}: content changed after writing")
            except OSError as exc:
                # Possibly antivirus. Leave it out; do not retry or work around it.
                notes.append(f"{label}/{target.name}: blocked ({type(exc).__name__})")
    return notes


if __name__ == "__main__":
    problems = build()
    print("\n".join(problems) if problems else "corpus written, all files read back intact")
    sys.exit(1 if problems else 0)
