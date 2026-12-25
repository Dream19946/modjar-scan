"""Mod name/id, shown for context only. It never affects the score."""
import json
import re

METADATA_FILES = ("fabric.mod.json", "META-INF/mods.toml", "META-INF/neoforge.mods.toml",
                  "plugin.yml")


def parse(name: str, data: bytes) -> str | None:
    text = data[:65536].decode("utf-8", "replace")
    mod_id = mod_name = None
    if name.endswith(".json"):
        try:
            doc = json.loads(text, strict=False)
            mod_id, mod_name = doc.get("id"), doc.get("name")
        except (ValueError, AttributeError, RecursionError):
            return None
    else:
        sep = "=" if name.endswith(".toml") else ":"
        id_key = "modId" if sep == "=" else "name"
        for key in (id_key, "displayName"):
            match = re.search(rf'^[ \t]*{key}[ \t]*{sep}[ \t]*["\']?([^"\'\r\n#]{{1,80}})', text, re.M)
            if match and key == id_key:
                mod_id = match.group(1).strip()
            elif match:
                mod_name = match.group(1).strip()
    if not mod_id and not mod_name:
        return None
    return f"{name}: id={str(mod_id)[:80]!r} name={str(mod_name)[:80]!r}"
