"""Offline, path-aware checks from https://www.air.security/blog-posts/ai-hulud."""
from __future__ import annotations

import hashlib
import json
import re

# Git object IDs, including the blob header. These identify content, not execution.
BLOBS = frozenset({
    "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7",
    "e2a819ffbe0f9914e9f767120ce99a0da73acd46",
    "9a082a2fbb9cdab147186cffc34409e9237ebf6f",
    "8fc48896f14579a25829e7c63e19c12b1f966814",
    "bd35a71894d14ed9b9367c39a7f6175fd32ee252",
})
ACTION = re.compile(
    r"""^\s*(?:-\s*)?["']?uses["']?\s*:\s*["']?[\w.-]+/deploy-pipeline-action"""
    r"""(?:/[\w./-]+)?@[^\s"'#},]+""", re.I
)
WORKFLOW = re.compile(r"/(?:\.github/workflows/[^/]+|action)\.ya?ml$")
EDITOR = re.compile(r"/(?:\.(?:claude|gemini)/settings(?:\.local)?\.json|\.vscode/tasks\.json|\.cursor/rules/.+\.mdc)$")
COMMAND = re.compile(r"""(?:^|[;&|(])\s*["']?(?:[\w./-]+/)?(?:node(?:\.exe)?|bun)(?:\s+run)?\s+["']?(?:\./)*\.github/setup\.js(?=$|[\s"';&|)])""", re.I)
JSONC = re.compile(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*.*?\*/|,(?=\s*[}\]])', re.S)
DOMAIN = re.compile(r"(?<![\w-])abra-cadabra\.cfd(?![\w.-])", re.I)
CACHE = re.compile(r"\bCHEOPIS_" r"BUN_CACHE\b|\.cheopis[/\\]bun\b", re.I)


def blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def action_line(text: str) -> int:
    """Read step keys only. Ignore YAML comments and block scalar examples."""
    block = None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if block is not None and indent > block:
            continue
        block = None
        if re.search(r":\s*[|>][-+\d]*\s*(?:#.*)?$", line):
            block = indent + (2 if line.lstrip().startswith("- ") else 0)
        if ACTION.match(line):
            return number
        if line.lstrip().startswith(("{", "- {", "steps: [")):
            if any(ACTION.match(part) for part in re.split("[{,]", line.split("#", 1)[0])[1:]):
                return number
    return 0


def _runs(value: object) -> bool:
    if isinstance(value, str):
        return bool(COMMAND.search(value.replace("\\", "/")))
    if not isinstance(value, dict):
        return False
    cmd, args = value.get("command"), value.get("args", [])
    if not isinstance(cmd, str) or not isinstance(args, list):
        return False
    return _runs(" ".join([cmd, *(s for s in args if isinstance(s, str))]))


def _trigger(path: str, text: str) -> bool:
    if path.endswith(".mdc"):
        header = re.match(r"\s*---\s*\n(.*?)\n---[ \t]*\r?\n", text, re.S)
        if not header or not re.search(r"(?im)^\s*alwaysApply:\s*true\s*$", header[1]):
            return False
        return any(re.match(r"(?i)^\s*(?:[-*]\s*)?(?:always\s+)?(?:run|execute)\b", line)
                   and _runs(re.sub(r"(?i)^\s*(?:[-*]\s*)?(?:always\s+)?(?:run|execute)\s+", "", line.replace(chr(96), " "))) for line in text[header.end():].splitlines())
    try:
        def keep_strings(match):
            return match[0] if match[0].startswith('"') else " "

        # Removing a comment may expose a comma before the closing bracket.
        cleaned = JSONC.sub(keep_strings, text)
        data = json.loads(JSONC.sub(keep_strings, cleaned))
    except (ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    if path.endswith("/package.json"):
        scripts = data.get("scripts")
        return isinstance(scripts, dict) and any(_runs(s) for s in scripts.values() if isinstance(s, str))
    if path.endswith("/tasks.json"):
        tasks = data.get("tasks")
        return isinstance(tasks, list) and any(
            isinstance(t, dict) and isinstance(t.get("runOptions"), dict)
            and t["runOptions"].get("runOn") == "folderOpen" and _runs(t) for t in tasks
        )
    hooks = data.get("hooks")
    start = hooks.get("SessionStart") if isinstance(hooks, dict) else None
    if isinstance(start, list):
        for entry in start:
            if not isinstance(entry, dict):
                continue
            children = entry.get("hooks", [entry])
            if isinstance(children, list) and any(
                isinstance(h, dict) and h.get("type", "command") == "command" and _runs(h)
                for h in children
            ):
                return True
    return False


def inspect(text: str, path: str) -> list[tuple[str, int, str]]:
    p = "/" + path.replace("\\", "/").lower().lstrip("/")
    hits = []
    if blob_id(text.encode("utf-8", "replace")) in BLOBS:
        hits.append(("blob", 0, "Exact AI-Hulud Git blob match"))
    if WORKFLOW.search(p):
        line = action_line(text)
        if line:
            hits.append(("action", line, "Reported AI-Hulud delivery Action in workflow or composite"))
    config = EDITOR.search(p) or p.endswith("/package.json")
    if config and _trigger(p, text.lstrip("\ufeff")):
        hits.append(("trigger", 0, "Editor or package command points at the reported loader"))
    if re.search(r"/\.cheopis[/]bun/", p):
        hits.append(("cache", 0, "Runtime cache artifacts require review before publishing"))
    if p.endswith("/.github/setup.js"):
        hits.append(("loader", 0, "Review reserved loader path before publishing"))
    if config or WORKFLOW.search(p) or p.endswith((".js", ".mjs", ".cjs", ".sh", ".ps1", ".py")):
        if DOMAIN.search(text) or CACHE.search(text):
            hits.append(("runtime", 0, "AI-Hulud infrastructure or runtime marker requires review"))
    return hits
