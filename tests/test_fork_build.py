import json
import subprocess

import pytest

from push_guard.guard import scan_git_push, scan_git_range, scan_text_for_secrets


def hits(path, text):
    return {f.rule_id for f in scan_text_for_secrets(text, path) if f.rule_id.startswith("fork_build.")}


@pytest.mark.parametrize("name", ["capture-secret.cjs", "chain-audit-probe.cjs", "cache-write-proof.cjs"])
def test_script(name):
    doc = json.dumps({"scripts": {"custom": "npm test && node './scripts/" + name + "'"}})
    assert hits("nested/package.json", doc) == {"fork_build.script"}
    assert not hits("package.json", doc.replace("scripts", "metadata", 1))
    assert not hits("package.json", doc.replace("node", "echo node"))
    assert not hits("package.json", doc.replace(name, name + ".old"))


def test_scoped_indicators():
    py = "[build-system]\nbuild-backend = '_audit_backend'\nbackend-path = ['.']"
    assert hits("pyproject.toml", py) == {"fork_build.backend"}
    assert not hits("pyproject.toml", py.replace("build-system", "tool.sample"))
    assert not hits("pyproject.toml", py.replace("_audit_backend", "ordinary"))
    assert hits("vercel.json", '{"installCommand":"node scripts/build_check.mjs"}') == {"fork_build.preview"}
    assert hits("netlify.toml", "[context.deploy-preview]\ncommand='node netlify_check.mjs'") == {"fork_build.preview"}
    assert not hits("netlify.toml", "[other]\ncommand='node netlify_check.mjs'")
    assert not hits("package.json", '{"scripts":{"build":"node build_check.mjs"}}')
    assert not hits("package.json", "{")
    marker = "ntfy." + "sh process." + "env create" + "Cipheriv"
    assert hits("renamed.mjs", marker) == {"fork_build.relay"}
    assert not hits("notes.md", marker)
    assert not hits("sample.js", "ntfy.sh process.env")
    assert not hits("sample.js", "unrelated." + marker)


def test_reverted_backend_in_real_outgoing_range(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null", *args],
                                       cwd=tmp_path, text=True).strip()

    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    git("commit", "-qm", "base", "--allow-empty")
    base = git("rev-parse", "HEAD")
    config = tmp_path / "pyproject.toml"
    config.write_text("[build-system]\nbackend-path = ['.']\n")
    git("add", ".")
    git("commit", "-qm", "first half")
    config.write_text(config.read_text() + "build-backend = '_audit_backend' # private-fixture\n")
    git("commit", "-qam", "second half")
    config.unlink()
    git("commit", "-qam", "remove example")
    head = git("rev-parse", "HEAD")
    assert git("diff", base, head) == ""
    for results in [scan_git_range(tmp_path, base),
                    scan_git_push(tmp_path, f"refs/heads/main {head} refs/heads/main {base}\n")]:
        assert "fork_build.backend" in {f.rule_id for f in results}
        assert "private-fixture" not in repr(results)


def test_independent_commands_and_multiline_settings():
    scripts = {"one": "echo 'capture-secret.cjs", "two": "node scripts/chain-audit-probe.cjs"}
    assert hits("package.json", json.dumps({"scripts": scripts})) == {"fork_build.script"}
    assert hits("netlify.toml", '[build]\ncommand = """npm ci\nnode docs_check.mjs"""')
    assert not hits("vercel.json", '{"buildCommand":"node normal.js build_check.mjs"}')
    assert not hits("vercel.json", '{"buildCommand":"echo work # node build_check.mjs"}')


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_continued_runtime(newline):
    cmd = "node \\" + newline + " ./scripts/capture-secret.cjs"
    assert hits("package.json", json.dumps({"scripts": {"check": cmd}}))
    assert hits("vercel.json", json.dumps({"buildCommand": cmd}))
    assert not hits("package.json", json.dumps({"scripts": {"check": cmd.replace("\\", "")}}))


def test_preload_argument_is_not_entry_point():
    def script(cmd):
        return hits("package.json", json.dumps({"scripts": {"test": cmd}}))

    assert script("node --require ./setup.js ./ci_env_check.mjs")
    assert script("node -r ./setup.js --import ./other.js ./ci_env_check.mjs")
    assert not script("node --eval 'noop' ./ci_env_check.mjs")
    assert not script("node -r ./setup.js ./ordinary.js ./ci_env_check.mjs")


@pytest.mark.parametrize("arg", ["--import ", "--require=", "-r ", "-r", "--loader="])
def test_preloaded_helper(arg):
    def script(option):
        value = "node " + option + "./ci_env_check.mjs ./ordinary.js"
        return hits("package.json", json.dumps({"scripts": {"check": value}}))

    assert script(arg)
    assert not script("--env-file ")
