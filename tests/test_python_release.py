"""Inert markers and archives only. No package imports or network operations."""
import hashlib
import io
import subprocess
import tarfile
import zipfile

import pytest

from push_guard.guard import scan_git_push, scan_git_range, scan_text_for_secrets
from push_guard.package_scan import scan_distribution

INIT = "demo/__init__.py"
MARKERS = ["os." + "environ", "'.aw" + "s/credentials'", "'.co" + "dex/auth.json'",
           "threading." + "Thread(", "urllib.request." + "urlopen("]
SAMPLE = "\n".join(MARKERS) + "\n# private-fixture\n"


def hits(text, name=INIT):
    return [h for h in scan_text_for_secrets(text, name) if h.rule_id.startswith("python_release.")]


@pytest.mark.parametrize("name", [INIT, "src/" + INIT, "nested/demo/worker.py"])
def test_suspicious_combination(name):
    found = hits(SAMPLE, name)
    assert len(found) == 1 and "private-fixture" not in str(found)
    assert not hits("# " + SAMPLE.replace("\n", "\n# "), name)
    assert not hits("os.environ.get('MODE')", name)
    assert not hits("\n".join(MARKERS[:3]), name)
    assert not hits("\n".join(MARKERS[3:]), name)
    assert not hits(SAMPLE, "README.md")


@pytest.mark.parametrize("filename,body", [
    ("requirements.txt", "PyMilvus[extra] == 3.0.6 ; python_version>'3'"),
    ("requirements.in", "pymilvus==3.1.0rc122"),
    ("pyproject.toml", '[project]\ndependencies=["pymilvus==3.0.6"]'),
    ("uv.lock", '[[package]]\nname="pymilvus"\nversion="3.0.6"'),
    ("Pipfile.lock", '{"default":{"pymilvus":{"version":"==3.0.6"}}}'),
    ("demo.dist-info/METADATA", "Name: PyMilvus\nVersion: 3.0.6\n"),
    ("pkg/PKG-INFO", "Name: demo\nVersion: 1\nRequires-Dist: pymilvus\n (==3.0.6)\n"),
])
def test_pins(filename, body):
    assert hits(body, filename)[0].rule_id == "python_release.pin"
    assert not hits(body.replace("3.0.6", "3.0.60").replace("rc122", "rc123"), filename)
    assert not hits(body, "README.md")


def test_metadata_boundaries():
    assert not hits("# pymilvus==3.0.6\notherpymilvus==3.0.6", "requirements.txt")
    assert not hits("Name: other\nVersion: 3.0.6\n\npymilvus==3.0.6", "METADATA")
    assert not hits('[[package]]\nname="pymilvus"\nversion="3.0.5"\n[[package]]\nname="other"\nversion="3.0.6"', "uv.lock")


@pytest.mark.parametrize("fmt", ["whl", "tar.gz"])
def test_built_artifact(tmp_path, fmt):
    dist = tmp_path / ("demo-1." + fmt)
    if fmt == "whl":
        with zipfile.ZipFile(dist, "w") as z:
            z.writestr(INIT, SAMPLE)
    else:
        with tarfile.open(dist, "w:gz") as t:
            info = tarfile.TarInfo("demo-1/src/" + INIT)
            info.size = len(SAMPLE)
            t.addfile(info, io.BytesIO(SAMPLE.encode()))
    findings = scan_distribution(dist, repo=tmp_path)
    assert any(f.rule_id == "python_release.collection" for f in findings)
    assert "private-fixture" not in str(findings)


def test_history_and_hook(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    git("commit", "-qm", "initial", "--allow-empty")
    base = git("rev-parse", "HEAD")
    path = tmp_path / INIT
    path.parent.mkdir()
    path.write_text("\n".join(MARKERS[:3]) + "\n")
    git("add", INIT)
    git("commit", "-qm", "first part")
    path.write_text(SAMPLE)
    git("commit", "-qam", "second part")
    path.unlink()
    git("commit", "-qam", "remove fixture")
    head = git("rev-parse", "HEAD")
    assert not git("diff", base, head)
    for findings in (scan_git_range(tmp_path, base),
                     scan_git_push(tmp_path, f"refs/heads/main {head} refs/heads/main {base}\n")):
        assert any(f.rule_id == "python_release.collection" for f in findings)
        assert "private-fixture" not in str(findings)


def test_reported_checksums(monkeypatch, tmp_path):
    from push_guard import python_release
    sample = b"inert example"
    digest = hashlib.sha256(sample).hexdigest()
    monkeypatch.setattr(python_release, "DIGESTS", {digest})
    assert hits(sample.decode(), "renamed.py")[0].rule_id == "python_release.digest"
    assert hits("pkg==1 --hash=sha256:" + digest, "requirements.txt")
    assert not hits(digest, "README.md")
    archive = tmp_path / "sample.whl"
    archive.write_bytes(sample)
    assert scan_distribution(archive, tmp_path)[0].rule_id == "python_release.digest"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("nested.bin", sample)
    assert scan_distribution(archive, tmp_path)[0].rule_id == "python_release.digest"
    assert not scan_distribution(archive, tmp_path, privacy_only=True)


def test_distinct_stores_and_context_required():
    assert not hits(SAMPLE.replace(MARKERS[2], MARKERS[1]))
    assert not hits("\n".join([MARKERS[1], MARKERS[2], MARKERS[-1]]))
    assert not hits("\n".join([MARKERS[0], MARKERS[1], MARKERS[2], MARKERS[3]]))
    assert hits("invalid = [\n# pymilvus", "pyproject.toml")[0].rule_id == "python_release.review"
