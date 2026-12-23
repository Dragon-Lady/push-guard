"""Read exact Python pins without installing packages or executing project code."""
import json
import re
import tomllib

PIN = re.compile(r"^([\w.-]+)(?:\[[^\]]+\])?\s*\(?\s*={2,3}\s*([0-9.]+(?:rc[0-9]+)?)(?=\s|[;)#]|$)", re.ASCII | re.I)


def supported(base):
    return base in {"METADATA", "PKG-INFO", "Pipfile.lock", "pyproject.toml",
                    "uv.lock", "pdm.lock", "poetry.lock"} or bool(re.fullmatch(
        r"(?:(?:requirements|constraints)[^/]*\.(?:txt|in)|pylock(?:\.[\w-]+)?\.toml)", base, re.I
    ))


def pins(base, text):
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
