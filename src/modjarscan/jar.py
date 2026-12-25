"""Bounded, in-memory zip enumeration for hostile input. Nothing is written to disk."""
import hashlib
import io
import zipfile
from dataclasses import dataclass
from typing import Iterator

from .indicators import redact

MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 40_000
MAX_ENTRY_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_DEPTH = 2


class JarRefused(Exception):
    pass


@dataclass
class Budget:
    entries: int = 0
    bytes: int = 0


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def open_archive(source, budget: Budget) -> zipfile.ZipFile:
    try:
        archive = zipfile.ZipFile(io.BytesIO(source) if isinstance(source, bytes) else source, "r")
    except Exception as exc:
        raise JarRefused(f"not a readable zip archive ({type(exc).__name__})") from exc
    infos = archive.infolist()
    declared = sum(i.file_size for i in infos)
    if budget.entries + len(infos) > MAX_ENTRIES:
        archive.close()
        raise JarRefused(f"entry count exceeds the limit of {MAX_ENTRIES}")
    if budget.bytes + declared > MAX_TOTAL_BYTES:
        archive.close()
        raise JarRefused(f"declared uncompressed size exceeds the limit of {MAX_TOTAL_BYTES} bytes")
    budget.entries += len(infos)
    budget.bytes += declared
    return archive


def read_entries(archive: zipfile.ZipFile, prefix: str,
                 notes: list[str]) -> Iterator[tuple[str, str, bytes]]:
    """Yield (raw name, display location, content); failures become coverage notes."""
    for info in archive.infolist():
        where = redact(prefix + info.filename)
        # The JVM will load a "directory" entry that carries data, so only skip empty ones.
        if info.is_dir() and info.file_size == 0:
            continue
        if info.flag_bits & 0x1:
            notes.append(f"encrypted entry not read: {where}")
            continue
        if info.file_size > MAX_ENTRY_BYTES:
            notes.append(f"entry over the {MAX_ENTRY_BYTES}-byte limit not read: {where}")
            continue
        try:
            with archive.open(info) as handle:
                data = handle.read(MAX_ENTRY_BYTES + 1)
        except Exception as exc:
            notes.append(f"unreadable entry ({type(exc).__name__}): {where}")
            continue
        yield info.filename, where, data[:MAX_ENTRY_BYTES]
