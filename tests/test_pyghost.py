import hashlib
from push_guard import scan_text_for_secrets
from push_guard import pyghost


def scan(s, path="requirements.txt"):
    return [f for f in scan_text_for_secrets(s, path) if f.rule_id.startswith("pyghost.")]


def test_release_set():
    assert len(pyghost.RELEASES) == 13
    assert len(pyghost.HASHES) == 12
    assert len(scan("\n".join(pyghost.RELEASES))) == 13
    for digest in pyghost.HASHES:
        assert scan("example==1 --hash=sha256:" + digest)
    assert not scan("# pyhrev99==0.0.1\nnotpyhrev99==0.0.1\npyhrev99==0.0.10")


def test_structured_pins():
    for path, data in [
        ("constraints-ci.txt", "PyHRev99[extra] == 0.0.1 ; python_version>'3'"),
        ("pyproject.toml", '[build-system]\nrequires=["pyhrev99==0.0.1"]'),
        ("pyproject.toml", '[tool.poetry.dependencies]\npyhrev99="0.0.1"'),
        ("METADATA", "Name: pyhrev99\nVersion: 0.0.1\n"),
        ("Pipfile.lock", '{"default":{"pyhrev99":{"version":"==0.0.1"}}}'),
        ("uv.lock", '[[package]]\nname="pyhrev99"\nversion="0.0.1"'),
    ]:
        assert scan(data, path)[0].rule_id == "pyghost.pin"
    assert not scan('[[package]]\nname="pyhrev99"\nversion="1"\n[[package]]\nname="other"\nversion="0.0.1"', "uv.lock")
    assert not scan("Name: other\nVersion: 1\n\npyhrev99==0.0.1", "METADATA")


def test_marker_context_and_archive(monkeypatch):
    assert scan("PYHOST_EXTRA_" + "ADMINS_201 = []", "bot.py")
    assert scan("api.telegram." + "org /home/" + "container", "hook.py")
    assert not scan("api.telegram.org", "hook.py")
    assert not scan("build-backend = 'hook'", "pyproject.toml")
    assert not scan("pyhrev99==0.0.1", "README.md")
    monkeypatch.setitem(pyghost.HASHES, hashlib.sha256(b"fixture").hexdigest(), "sample")
    assert pyghost.archive_match(b"fixture") == "sample"
    assert not pyghost.archive_match(b"other")


def test_wrapper_dependencies():
    headers = "Name: sample\nVersion: 1\nRequires-Dist: harmless\nRequires-Dist: pyhrev99\n (==0.0.1)\n"
    for base in ("METADATA", "PKG-INFO"):
        assert scan(headers, base)[0].rule_id == "pyghost.pin"
        assert not scan("Name: sample\nVersion: 1\n\n" + headers, base)
