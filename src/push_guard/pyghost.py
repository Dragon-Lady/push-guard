"""Read-only PyGhost checks. No project imports or build hooks."""
import hashlib
import json
import re
import tomllib
from pathlib import PurePosixPath

# OX Security published twelve source archive checksums. The OSV record
# MAL-2026-22006 confirms the extra pin, without a verified archive digest.
RELEASES = {
    "pyhrev99==0.0.1": "4d25c80fda1c4858de78f718c14d63f27953f36bd849d0d80f771bd325cf6248",
    "pyhrev101==0.0.1": "2cb07f349caedd0ced1f7e7d80ec522b2b2c9cdf14b65a3234c2fb762cff957d",
    "pyhrev101==0.0.2": "1f58b4dd370b9ae87a0ed80aaf5bac34d96b3089a7d7be1b457b8d7b2eba91a5",
    "pyhrev101==0.0.3": "8bd12ac049449b94822b9a87858883882fd20f11658408a2601b0f6ce6a37c7e",
    "pyhrev101==0.0.4": "2b010d8a6435578c4a65f481917097bf81b9bb90ae3966dfeaf406a5353d1747",
    "pyhrev101==0.0.5": "48f6666f8fee1dbe0118222ac6be6feacc3db275bee1969040b6fc75daf7f1ff",
    "pyhrev101==0.0.6": "56c87ddcd57f84209904037ac645f5eeca8a7087f3bba4ff7e7a2f077f425f1a",
    "pyhrev101==0.0.7": "9323cf671629a113cee78f4aa7bf1ea8fb8e083ecba8e46d8da62d668439da7d",
    "pyhrev101==0.0.8": "a4a31d0cd173076db551fa8e0444ea5cb24afc78175ee8e247f11805ec18354f",
    "pyhrev102==0.0.1": "63cf0c90def786c56dc1a05ee88dd00f9441a3a9bf605d83953558f908b3663e",
    "pyhrev200==1.0.0": "c1131927b377e93352a92a05f5d66fed85f79dee80255162138c2a55d96e9230",
    "pyhrev201==1.0.0": "4b842ea1164721ef2d241fe7029b9198176b375a64d24b60dd5351d0c677c355",
    "pysyshelper201==1.0.4": None
}
NAMES = {pin.split("==")[0] for pin in RELEASES}
HASHES = {digest: pin for pin, digest in RELEASES.items() if digest}
MARKER = re.compile(r"\b(?:STEALTH_DUAL_ADMIN_10[23]|_StealthAdmin[I]D|PYHOST_EXTRA_ADMINS_20[1])\b")
PIN = re.compile(r"^([\w.-]+)(?:\[[^\]]+\])?\s*\(?\s*={2,3}\s*([0-9.]+)(?=\s|[;)#]|$)", re.ASCII)


def archive_match(data):
    return HASHES.get(hashlib.sha256(data).hexdigest())


def _pins(base, text):
    if base in {"METADATA", "PKG-INFO"}:
        headers = text.partition("\n\n")[0]
        name = re.search(r"^Name:[ \t]*(\S+)[ \t]*$", headers, re.M | re.I)
        version = re.search(r"^Version:[ \t]*(\S+)[ \t]*$", headers, re.M | re.I)
        if name and version:
            yield name[1].lower() + "==" + version[1]
        unfolded = re.sub(r"\n[ \t]+", " ", headers)
        for dependency in re.findall(r"^Requires-Dist:[ \t]*(.*)$", unfolded, re.M | re.I):
            match = PIN.match(dependency.strip())
            if match:
                yield match[1].lower() + "==" + match[2]
        return
    if base == "Pipfile.lock":
        obj = json.loads(text)
        for section in ("default", "develop"):
            for name, item in obj.get(section, {}).items():
                if isinstance(item, dict):
                    yield name.lower() + str(item.get("version", ""))
        return
    if base == "pyproject.toml":
        obj = tomllib.loads(text)
        project = obj.get("project", {})
        if isinstance(project.get("name"), str):
            yield project["name"].lower() + "==" + str(project.get("version", ""))
        poetry = obj.get("tool", {}).get("poetry", {})
        for table in [poetry, *poetry.get("group", {}).values()]:
            for name, spec in table.get("dependencies", {}).items():
                if isinstance(spec, dict):
                    spec = spec.get("version")
                if isinstance(spec, str):
                    yield name.lower() + "==" + spec.removeprefix("==")
        groups = [project.get("dependencies", []), obj.get("build-system", {}).get("requires", []),
                  *project.get("optional-dependencies", {}).values(), *obj.get("dependency-groups", {}).values()]
        lines = (s for group in groups if isinstance(group, list) for s in group if isinstance(s, str))
    elif base in {"uv.lock", "poetry.lock", "pdm.lock"} or base.startswith("pylock"):
        obj = tomllib.loads(text)
        for item in obj.get("packages" if base.startswith("pylock") else "package", []):
            yield str(item.get("name", "")).lower() + "==" + str(item.get("version", ""))
        return
    else:
        lines = text.replace("\\\n", " ").splitlines()
    for line in lines:
        match = PIN.match(line.strip())
        if match:
            yield match[1].lower() + "==" + match[2]


def inspect(text, path):
    base = PurePosixPath(path.replace("\\", "/")).name
    if base.endswith(".py"):
        if any(MARKER.search(line) for line in text.splitlines() if not line.lstrip().startswith("#")):
            yield "persistence", 0, "Review a PyGhost administrator marker before running this code"
        if base == "hook.py" and "api.telegram.org" in text and (
            "pyhost_cloud.db" in text or "/home/container" in text
        ):
            yield "hook", 0, "Review a Python build hook combining Telegram and hosting indicators"
        return
    if base not in {"METADATA", "PKG-INFO", "Pipfile.lock", "pyproject.toml",
                    "uv.lock", "pdm.lock", "poetry.lock"} and not re.fullmatch(
        r"(?:(?:requirements|constraints)[^/]*\.(?:txt|in)|pylock(?:\.[\w-]+)?\.toml)", base, re.I
    ):
        return
    text = text.replace("\r\n", "\n")
    for digest in set(re.findall(r"(?i)\b[0-9a-f]{64}\b", text)):
        if digest.lower() in HASHES:
            yield "digest", 0, "Metadata references a reported PyGhost source archive checksum"
    if not any(name in text.lower() for name in NAMES):
        return
    try:
        for pin in sorted(set(_pins(base, text)) & RELEASES.keys()):
            yield "pin", 0, f"Reported PyGhost release {pin}. Do not build or install it"
    except (ValueError, TypeError, AttributeError, RecursionError):
        yield "review", 0, "Unparsed metadata mentions a PyGhost package. Review it before publishing"

