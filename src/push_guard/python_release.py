"""Offline Python package checks. Never import the inspected package."""
import hashlib
import re
from pathlib import PurePosixPath

from . import python_metadata

# https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer
PINS = {"pymilvus==3.0.6", "pymilvus==3.1.0rc122"}
DIGESTS = {
    "4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef",
    "cb09b05151f251c0daa552122b8e9a61922ff305102dc9ffdd46d9973daaed8d",
    "c85afda291f2f942f4d6972b7085cfd04837abcb6c377c01f8c2f8b5096d98ab",
}
_STORE = re.compile(
    r"\.(aws|azure|kube|claude|codex|gemini|openclaw|git-credentials|netrc|vault-token)\b"
    r"|/(opencode|gcloud)/", re.I)
_NETWORK = re.compile(
    r"\b(?:urlopen|requests\.post|httpx\.post|HTTPS?Connection|sendall|create_connection)\s*\(")
_CONTEXT = re.compile(r"\b(?:os\.environ|Thread\s*\(|gzip\.compress\s*\()|/proc/\d+/environ")


def known_file(data):
    return hashlib.sha256(data).hexdigest() in DIGESTS


def inspect(text, path):
    base = PurePosixPath(path.replace("\\", "/")).name
    if base.lower().endswith(".py"):
        if known_file(text.encode("utf-8", errors="replace")):
            yield "digest", 0, "Reported PyMilvus source checksum"
            return
        stores = set()
        network = context = None
        for number, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for match in _STORE.finditer(line):
                stores.add((match[1] or match[2]).lower())
            if _NETWORK.search(line):
                network = number
            if _CONTEXT.search(line):
                context = number
            if network and context and len(stores) >= 2:
                yield "collection", network, (
                    "Python code references multiple credential stores, a network operation "
                    "and environment access, background work or compression. Review before import."
                )
                return
        return
    if not python_metadata.supported(base):
        return
    if any(m[0].lower() in DIGESTS for m in re.finditer(r"(?i)\b[0-9a-f]{64}\b", text)):
        yield "digest", 0, "Metadata references a reported PyMilvus checksum"
    if "pymilvus" not in text.lower():
        return
    try:
        for pin in python_metadata.pins(base, text.replace("\r\n", "\n")):
            if pin.lower() in PINS:
                yield "pin", 0, "Compromised PyMilvus release. Do not install or import it"
                return
    except (ValueError, TypeError, AttributeError, RecursionError):
        yield "review", 0, "Unparsed Python metadata mentions PyMilvus. Review before publishing"
