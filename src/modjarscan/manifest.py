def parse_manifest(data: bytes) -> dict[str, str]:
    """Main section of META-INF/MANIFEST.MF, with continuation lines joined."""
    attributes: dict[str, str] = {}
    key = None
    for line in data.decode("utf-8", "replace").splitlines():
        if not line.strip():
            if attributes:
                break
        elif line.startswith(" ") and key:
            attributes[key] += line[1:]
        elif ":" in line:
            key, value = line.split(":", 1)
            key = key.strip().lower()
            attributes[key] = value.strip()
    return attributes


def agent_attributes(attributes: dict[str, str]) -> list[str]:
    names = ("Premain-Class", "Agent-Class", "Launcher-Agent-Class", "Can-Retransform-Classes")
    return [n for n in names
            if attributes.get(n.lower()) and attributes[n.lower()].lower() != "false"]
