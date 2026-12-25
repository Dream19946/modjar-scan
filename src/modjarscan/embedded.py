"""Classify resources whose content does not fit their name."""
import math
from collections import Counter

from .images import IMAGE_EXTENSIONS

_EXPECTED = {
    "class": {"class"},
    "zip": {"jar", "zip", "war", "mcpack", "litemod"},
    "pe": {"dll", "exe", "pyd", "node"},
}
_COMPRESSED_EXTENSIONS = {"png", "gif", "jpg", "jpeg", "webp", "ogg", "mp3", "wav", "flac", "mp4",
                          "webm", "zip", "jar", "gz", "xz", "zst", "br", "lzma", "bz2", "7z",
                          "ttf", "otf", "woff", "woff2", "nbt", "dat", "ktx", "ktx2", "dds",
                          "class", "dll", "so", "dylib", "jnilib", "exe"}


def extension(name: str) -> str:
    base = name.rstrip("/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def disguise(name: str, kind: str) -> str | None:
    """'image' or 'other' when executable/archive content is stored under an unrelated name."""
    ext = extension(name)
    if kind not in ("class", "zip", "pe", "elf"):
        return None
    if ext in IMAGE_EXTENSIONS:
        return "image"
    if kind in _EXPECTED and ext not in _EXPECTED[kind]:
        return "other"
    return None


def entropy(data: bytes) -> float:
    sample = data[:65536]
    if not sample:
        return 0.0
    total = len(sample)
    return -sum(c / total * math.log2(c / total) for c in Counter(sample).values())


def is_opaque(name: str, data: bytes, kind: str) -> bool:
    """A sizeable random-looking resource of no recognised format."""
    return (kind == "other" and len(data) >= 4096
            and extension(name) not in _COMPRESSED_EXTENSIONS and entropy(data) >= 7.6)
