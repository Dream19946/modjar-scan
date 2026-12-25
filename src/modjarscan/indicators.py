"""Pattern matching over extracted text. Returns categories and counts, never matched values."""
import base64
import binascii
import re

_PATTERNS = {
    "webhook": re.compile(r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{5,25}/[\w-]{20,}", re.I),
    "webhook_ref": re.compile(r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks", re.I),
    "paste": re.compile(r"(?:pastebin\.com/raw|hastebin\.com/raw|paste\.ee/r/|rentry\.co/[\w-]+/raw|"
                        r"raw\.githubusercontent\.com/|gist\.githubusercontent\.com/)", re.I),
    "ip_url": re.compile(r"https?://(?!(?:127|10|0)\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)"
                         r"(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", re.I),
    "url": re.compile(r"https?://[\w.-]+\.[a-z]{2,}", re.I),
}

CREDENTIAL_PATTERNS = {
    "Discord token storage path": re.compile(r"Local Storage(?:[\\/]{1,4}|\W{1,6})leveldb|"
                                             r"discord(?:canary|ptb)?[\\/]{1,4}Local Storage", re.I),
    "browser saved-password database": re.compile(r"(?:^|[\\/\"'])Login Data(?:$|[\\/\"'\r\n])", re.M),
    "Roblox session cookie name": re.compile(r"\.ROBLOSECURITY"),
    "Steam login files": re.compile(r"loginusers\.vdf|(?<![A-Za-z])ssfn(?![A-Za-z])"),
}

_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,4096}={0,2}")


def scan_text(text: str) -> dict[str, int]:
    hits = {}
    for category, pattern in (*_PATTERNS.items(), *CREDENTIAL_PATTERNS.items()):
        count = sum(1 for _ in pattern.finditer(text))
        if count:
            hits[category] = count
    return hits


def scan_base64(strings: list[str]) -> dict[str, int]:
    """Indicators that only appear after base64 decoding a constant."""
    hits: dict[str, int] = {}
    for value in strings:
        if not _BASE64.fullmatch(value):
            continue
        try:
            raw = base64.b64decode(value.rstrip("=") + "=" * (-len(value.rstrip("=")) % 4),
                                   altchars=b"-_" if "-" in value or "_" in value else None)
            decoded = raw.decode("ascii")
        except (binascii.Error, ValueError):
            continue
        for category, count in scan_text(decoded).items():
            hits[category] = hits.get(category, 0) + count
    return hits


def redact(text: str) -> str:
    """Applied to jar-controlled names before they reach a report."""
    text = re.sub(r"(webhooks[/\\_]+)[\w/\\-]+", r"\1[redacted]", text, flags=re.I)
    return re.sub(r"[A-Za-z0-9_+=.-]{60,}", "[long-token-redacted]", text)
