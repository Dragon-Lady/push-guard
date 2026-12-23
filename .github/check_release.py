"""Compare package files against Git objects without importing project code."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib
import zipfile

# A changed initializer needs explicit review. A literal version bump is allowed.
INITIALIZER = "f8b4361979d438f162721335c55be8bbfdda40d67f0531970dff310e8a90965a"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def git(*args):
    return subprocess.check_output(["git", *args])


def read_source():
    commit = git("rev-parse", "HEAD").decode().strip()
    require(commit == os.environ.get("GITHUB_SHA", commit), "Unexpected checkout")
    config = tomllib.loads(git("show", commit + ":pyproject.toml").decode())["project"]
    version = config["version"]
    package = config["name"].replace("-", "_")
    if os.environ.get("GITHUB_EVENT_NAME") == "release":
        require(os.environ.get("GITHUB_REF") == "refs/tags/v" + version, "Release tag mismatch")
    files = {}
    for raw in git("ls-tree", "-r", "-z", commit, "--", "src/").split(b"\0"):
        if raw:
            meta, name = raw.decode().split("\t", 1)
            require(meta.startswith("100644 blob ") and name.startswith(f"src/{package}/")
                    and name.endswith(".py"), "Review new source file type or location")
            files[name[4:]] = git("cat-file", "blob", meta.split()[2])
    init = package + "/__init__.py"
    require([p for p in files if p.endswith("/__init__.py")] == [init], "Review initializer set")
    require(Path("src", init).read_bytes() == files[init], "Modified initializer in checkout")
    normalized = re.sub(rb'(?m)^__version__ = "[0-9]+\.[0-9]+\.[0-9]+(?:\.dev[0-9]+)?"$',
                        b'__version__ = "VERSION"', files[init], count=1)
    require(hashlib.sha256(normalized).hexdigest() == INITIALIZER, "Review initializer change")
    return f"{package}-{version}", files


def verify(directory, stem, files):
    wheel = directory / (stem + "-py3-none-any.whl")
    source = directory / (stem + ".tar.gz")
    require(set(directory.iterdir()) == {wheel, source} and not any(
        p.is_symlink() for p in (wheel, source)), "Unexpected distribution set")
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        require(len(names) == len(set(names)), "Duplicate wheel path")
        actual = {n for n in names if not n.startswith(stem + ".dist-info/")}
        require(actual == set(files), "Unexpected wheel contents")
        for n, data in files.items():
            require(z.getinfo(n).file_size == len(data) and z.read(n) == data, "Wheel mismatch")
    with tarfile.open(source, "r:gz") as t:
        names = t.getnames()
        require(len(names) == len(set(names)) and all(m.isdir() or m.isfile() for m in t),
                "Duplicate or nonregular source entry")
        expected = {f"{stem}/src/{n}": data for n, data in files.items()}
        actual = {n for n in names if n.startswith(stem + "/src/") and n.endswith(".py")}
        require(actual == set(expected), "Unexpected packaged source files")
        for n, data in expected.items():
            require(t.getmember(n).size == len(data) and t.extractfile(n).read() == data,
                    "Source archive mismatch")


if __name__ == "__main__":
    stem, files = read_source()
    if len(sys.argv) == 2:
        verify(Path(sys.argv[1]), stem, files)
    print("Release checks passed for", stem)
