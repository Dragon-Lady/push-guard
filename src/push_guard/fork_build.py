"""Review build entry points used in the December fork-PR campaign, offline."""

import json
import re
import shlex
import tomllib

# Exact names from the StepSecurity report linked in the README. Generic
# preview names only count in a configured preview command.
HELPERS = {
    "capture-secret.cjs", "cache-write-proof.cjs", "chain-audit-probe.cjs",
    "ci_env_check.mjs", ".ci_audit.py",
}
PREVIEW = {
    "build_env_probe.mjs", "deep_probe.mjs", "pid1_probe.mjs", "bo_probe.mjs",
    "build_check.mjs", "prisma_check.mjs", "netlify_check.mjs", "www_check.mjs",
    "site_check.mjs", "docs_check.mjs",
}
RUNTIMES = {"node", "node.exe", "bun", "python", "python3"}
RELAY = re.compile(r"(?<![\w.-])ntfy\.sh(?=[:/'\"\s]|$)", re.I)


PRELOAD = {"-r", "--require", "--import", "--loader", "--experimental-loader"}
VALUE_OPTIONS = {
    "-C", "--conditions", "--env-file", "--env-file-if-exists",
}
# Remove escaped physical newlines before tokenization. Preserve paired
# backslashes and single-quoted text.
_CONTINUATION = re.compile(r"'[^']*'|\\(?:\r?\n|.)")


def _runs(command, names):
    if not isinstance(command, str):
        return False
    if "\\" in command:
        command = _CONTINUATION.sub(
            lambda m: "" if m[0].endswith("\n") else m[0], command
        )
    if not any(name in command for name in names):
        return False
    for line in command.splitlines():
        try:
            if _runs_line(line, names):
                return True
        except ValueError:
            # A malformed quote cannot hide the next independent script.
            continue
    return False


def _runs_line(line, names):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    state = "start"
    for token in lexer:
        if token and not token.strip(";&|()"):
            state = "start"
        elif state == "start":
            if re.match(r"^[A-Za-z_]\w*=", token) or token == "env":
                continue
            state = "runtime" if token.split("/")[-1] in RUNTIMES else "skip"
        elif state in {"preload", "option-value"}:
            if state == "preload" and token.split("/")[-1] in names:
                return True
            state = "runtime"
        elif state == "runtime":
            option, equals, value = token.partition("=")
            if option in PRELOAD:
                if not equals:
                    state = "preload"
                elif value.split("/")[-1] in names:
                    return True
                continue
            if token.startswith("-r") and token[2:].split("/")[-1] in names:
                return True
            if token in VALUE_OPTIONS:
                state = "option-value"
                continue
            if token in {"-e", "--eval", "-p", "--print", "-c", "-m"}:
                state = "skip"
                continue
            if token.startswith("-"):
                continue
            if token.split("/")[-1] in names:
                return True
            state = "skip"
    return False


def _entry(base, text):
    if base in ("package.json", "vercel.json"):
        data = json.loads(text)
        if not isinstance(data, dict):
            return
        if base == "package.json":
            scripts = data.get("scripts")
            if isinstance(scripts, dict) and any(_runs(v, HELPERS) for v in scripts.values()):
                return "script"
        elif any(_runs(data.get(k), HELPERS | PREVIEW) for k in ("installCommand", "buildCommand")):
            return "preview"
    elif base == "pyproject.toml":
        build = tomllib.loads(text).get("build-system")
        if (isinstance(build, dict) and build.get("build-backend") == "_audit_backend"
                and isinstance(build.get("backend-path"), list) and build["backend-path"]):
            return "backend"
    elif base == "netlify.toml":
        data = tomllib.loads(text)
        contexts = data.get("context")
        groups = [data.get("build")]
        if isinstance(contexts, dict):
            groups.extend(contexts.values())
        if any(isinstance(g, dict) and _runs(g.get("command"), HELPERS | PREVIEW) for g in groups):
            return "preview"
    elif base.endswith((".js", ".mjs", ".cjs")) and RELAY.search(text):
        if re.search(r"\bprocess\.env\b", text) and re.search(r"\b(?:publicEncrypt|createCipheriv)\b", text):
            return "relay"


def inspect(text, path):
    base = path.replace("\\", "/").split("/")[-1]
    try:
        kind = _entry(base, text)
    except (ValueError, RecursionError):
        # Preserve other scanner results when a document or command is malformed.
        return
    if kind:
        yield kind, 0, "Review fork PR build indicator and CI artifact access before pushing"
