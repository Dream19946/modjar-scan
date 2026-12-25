import os

from . import classfile, embedded, images, indicators, jar, manifest, modmeta, scoring
from .model import EntryReport, JarReport

_MAX_TEXT = 4 * 1024 * 1024
# Array elements built in code before it counts as assembling hidden data.
_BUILT_DATA_MIN = 32
_CAPABILITY_RULES = {"reflect": "MJ-REFLECT", "loader": "MJ-LOADER", "exec": "MJ-EXEC",
                     "net": "MJ-NET", "crypto": "MJ-CRYPTO", "script": "MJ-SCRIPT",
                     "session": "MJ-SESSION"}
_INDICATOR_RULES = {"webhook": "MJ-WEBHOOK", "webhook_ref": "MJ-WEBHOOK-REF",
                    "paste": "MJ-PASTE", "ip_url": "MJ-IPURL", "url": "MJ-URL"}


class _Context:
    def __init__(self, report: JarReport):
        self.report = report
        self.signals = scoring.Signals()
        self.budget = jar.Budget()
        self.credential_categories: set[str] = set()
        self.stats = {"archives": 0, "entries": 0, "classes": 0, "images": 0, "text": 0, "other": 0}

    def note(self, text: str):
        self.report.coverage_notes.append(text)


def _record_indicators(ctx: _Context, hits: dict[str, int], where: str, encoded: bool):
    for category, count in hits.items():
        detail = f"{where}: {count} match(es){' after base64 decoding' if encoded else ''} (value redacted)"
        if category in indicators.CREDENTIAL_PATTERNS:
            ctx.credential_categories.add(category)
            ctx.signals.add("MJ-CREDPATH", f"{category} in {detail}")
        else:
            ctx.signals.add(_INDICATOR_RULES[category], detail)
        if encoded and category != "url":
            ctx.signals.add("MJ-B64", f"{category} in {detail}")


def _check_class(ctx: _Context, where: str, data: bytes):
    try:
        strings = classfile.utf8_strings(data)
    except classfile.ClassFormatError as exc:
        ctx.note(f"class not parsed ({exc}): {where}")
        return
    ctx.stats["classes"] += 1
    caps = classfile.capabilities(strings)
    for cap, rule in _CAPABILITY_RULES.items():
        if cap in caps:
            ctx.signals.add(rule, where)
    if "loader" in caps:
        if "image" in caps:
            ctx.signals.add("MJ-C-IMAGE-LOADER", where)
        if "net" in caps:
            ctx.signals.add("MJ-C-FETCH-LOAD", where)
        if "crypto" in caps:
            ctx.signals.add("MJ-C-DECRYPT-LOAD", where)
    if caps & {"loader", "net", "reflect", "exec"}:
        try:
            stores = classfile.array_stores(data)
        except classfile.ClassFormatError as exc:
            ctx.note(f"bytecode not inspected ({exc}): {where}")
            stores = 0
        if stores >= _BUILT_DATA_MIN:
            detail = f"{where}: {stores} array elements written one by one"
            ctx.signals.add("MJ-BUILT", detail)
            if "loader" in caps:
                ctx.signals.add("MJ-C-BUILT-LOAD", detail)
            if "net" in caps:
                ctx.signals.add("MJ-BUILT-NET", detail)
    _record_indicators(ctx, indicators.scan_text("\n".join(strings)), where, False)
    _record_indicators(ctx, indicators.scan_base64(strings), where, True)


def _check_image(ctx: _Context, where: str, data: bytes, kind: str):
    ctx.stats["images"] += 1
    end = images.image_end(data, kind)
    if end is None:
        ctx.note(f"{kind} structure could not be followed to its end: {where}")
        return
    tail = data[end:]
    if not tail.strip(b"\x00\r\n\t "):
        return
    detail = f"{where}: {len(tail)} bytes after the {kind} end marker at offset {end}"
    found = images.trailing_kind(tail)
    if found in ("class", "zip", "pe", "elf"):
        ctx.signals.add("MJ-IMG-PAYLOAD", f"{detail}, contains {found} data")
    elif found == "other" and len(tail) >= 512 and embedded.entropy(tail) >= 7.0:
        ctx.signals.add("MJ-IMG-BLOB", f"{detail}, high entropy")
    else:
        ctx.signals.add("MJ-IMG-TRAIL", f"{detail}, looks like {found}")


def _check_entry(ctx: _Context, name: str, where: str, data: bytes, depth: int):
    kind = images.sniff(data)
    ext = embedded.extension(name)
    ctx.stats["entries"] += 1
    ctx.report.entries.append(EntryReport(where, len(data), kind))

    disguised = embedded.disguise(name, kind)
    if disguised == "image":
        ctx.signals.add("MJ-MISMATCH", f"{where}: image file name, {kind} content")
    elif disguised:
        ctx.signals.add("MJ-HIDDEN", f"{where}: {kind} content, {len(data)} bytes")
    if disguised and kind in ("pe", "elf"):
        ctx.signals.add("MJ-HIDDEN-NATIVE", f"{where}: native program under another file type")

    if kind == "class":
        _check_class(ctx, where, data)
    elif kind in ("png", "gif", "jpeg"):
        _check_image(ctx, where, data, kind)
    elif kind == "zip":
        if depth >= jar.MAX_DEPTH:
            ctx.note(f"nested archive beyond depth {jar.MAX_DEPTH} not opened: {where}")
        else:
            _scan_archive(ctx, data, where + "!/", depth + 1)
    elif kind in ("pe", "elf", "macho"):
        ctx.note(f"native binary not analysed: {where}")
        if ext == "exe":
            ctx.signals.add("MJ-EXE", where)
    elif ext == "class":
        ctx.note(f".class entry is not class data: {where}")
        if embedded.entropy(data) >= 7.0 and len(data) >= 512:
            ctx.signals.add("MJ-OPAQUE", f"{where}: .class name, random-looking content")
    elif b"\0" not in data[:4096]:
        ctx.stats["text"] += 1
        if len(data) > _MAX_TEXT:
            ctx.note(f"text entry only searched up to {_MAX_TEXT} bytes: {where}")
        text = data[:_MAX_TEXT].decode("utf-8", "replace")
        _record_indicators(ctx, indicators.scan_text(text), where, False)
    else:
        ctx.stats["other"] += 1
        if embedded.is_opaque(name, data, kind):
            ctx.signals.add("MJ-OPAQUE", f"{where}: {len(data)} bytes")

    if name == "META-INF/MANIFEST.MF":
        attrs = manifest.agent_attributes(manifest.parse_manifest(data))
        if attrs:
            ctx.signals.add("MJ-AGENT", f"{where}: {', '.join(attrs)}")
    if name in modmeta.METADATA_FILES:
        info = modmeta.parse(name, data)
        if info:
            ctx.report.mod_info.append(indicators.redact(info))


def _scan_archive(ctx: _Context, source, prefix: str, depth: int):
    try:
        archive = jar.open_archive(source, ctx.budget)
    except jar.JarRefused as exc:
        ctx.note(f"archive not scanned, {exc}: {prefix.rstrip('!/') or 'top level'}")
        return
    ctx.stats["archives"] += 1
    if depth == 0:
        ctx.report.scanned = True
    with archive:
        for name, where, data in jar.read_entries(archive, prefix, ctx.report.coverage_notes):
            try:
                _check_entry(ctx, name, where, data, depth)
            except Exception as exc:
                ctx.note(f"analysis failed ({type(exc).__name__}): {where}")


def scan_jar(path) -> JarReport:
    report = JarReport(path=str(path))
    ctx = _Context(report)
    try:
        if os.path.getsize(path) > jar.MAX_FILE_BYTES:
            ctx.note(f"file over the {jar.MAX_FILE_BYTES}-byte limit, not scanned")
        else:
            report.sha256 = jar.sha256_file(path)
            _scan_archive(ctx, str(path), "", 0)
    except OSError as exc:
        ctx.note(f"file could not be read ({type(exc).__name__})")
    report.findings, report.score, report.level = scoring.evaluate(
        ctx.signals, len(ctx.credential_categories))
    report.stats = ctx.stats
    return report
