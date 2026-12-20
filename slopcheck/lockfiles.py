"""Read the exact installed versions out of lockfiles: npm, yarn, pnpm, poetry, uv and Pipenv.

A lockfile lists every package that gets installed, the dependencies of dependencies included, so these
are what the known-malware and known-vulnerability checks run on.
"""

from __future__ import annotations

import bisect
import json
import re
import tomllib
from pathlib import Path

from .model import Dependency

LOCKFILES = {"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
             "poetry.lock": "pypi", "uv.lock": "pypi", "Pipfile.lock": "pypi"}


def is_lockfile(path: Path) -> bool:
    return path.name in LOCKFILES


class Lines:
    """Line numbers for `name` + `version` pairs. Entries come in file order, so each search starts where the
    previous one ended and only goes back to the top of the file when that finds nothing."""

    def __init__(self, text: str):
        self.text = text
        self.newlines = [m.start() for m in re.finditer("\n", text)]
        self.pos = 0

    def at(self, pos: int) -> int:
        return bisect.bisect_left(self.newlines, pos) + 1

    def of(self, *needles: str) -> int:
        for start in (self.pos, 0):
            pos = start
            for needle in needles:
                i = self.text.find(needle, pos)
                if i < 0:
                    break
                pos = i
            else:
                break
        self.pos = pos
        return self.at(pos)

    def word(self, name: str) -> int:
        """Line of `name` standing alone, not inside a longer name; 1 when it is not in the text."""
        def part_of_name(c: str) -> bool:     # what `[\w.-]` matches
            return c.isalnum() or c in "_.-"

        for start in (self.pos, 0):
            i = self.text.find(name, start)
            while i >= 0 and (i and part_of_name(self.text[i - 1]) or
                              part_of_name(self.text[i + len(name):i + len(name) + 1] or " ")):
                i = self.text.find(name, i + 1)
            if i >= 0:
                self.pos = i
                return self.at(i)
        return 1


def _object(text: str) -> dict:
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    return doc


def _table(value) -> dict:
    return value if isinstance(value, dict) else {}


def _dep(name, ecosystem, file, line, version, from_registry=True):
    return Dependency(name, ecosystem, file, line, from_registry, version=version, direct=False)


def parse_package_lock(text: str, file: str) -> list[Dependency]:
    doc, lines, out = _object(text), Lines(text), []
    packages = doc.get("packages")
    if isinstance(packages, dict):                            # lockfileVersion 2 and 3
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or meta.get("link") or "node_modules/" not in key:
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[1]
            version = meta.get("version")
            resolved = str(meta.get("resolved") or "")
            registry = not resolved or resolved.startswith("https://registry.") or "/-/" in resolved
            if version and isinstance(name, str) and isinstance(version, str):
                out.append(_dep(name, "npm", file, lines.of(f'"{key}"'), version, registry))
        return out

    # lockfileVersion 1: nested "dependencies", walked with a stack because the nesting is the file's to choose
    stack = [iter(_table(doc.get("dependencies")).items())]
    while stack:
        for name, meta in stack[-1]:
            if isinstance(meta, dict) and meta.get("version"):
                version = str(meta["version"])
                registry = not version.startswith(("file:", "git", "http", "github:", "link:"))
                out.append(_dep(name, "npm", file, lines.of(f'"{name}"', f'"{version}"'), version, registry))
                stack.append(iter(_table(meta.get("dependencies")).items()))
                break
        else:
            stack.pop()
    return out


# One way to match each indented line: `[ \t]+[^\n]*` could split the indent of every line N ways, and an entry
# without a version line then took exponential time (14 lines: 30 s).
_YARN_ENTRY = re.compile(r'^"?((?:@[^@/\s"]+/)?[^@\s",]+)@[^\n]*:\n(?:[ \t][^\n]*\n)*?[ \t]+version:?\s+"?([^"\s]+)"?',
                         re.M)


def parse_yarn_lock(text: str, file: str) -> list[Dependency]:
    lines, out = Lines(text), []
    for m in _YARN_ENTRY.finditer(text):
        header = text[m.start():text.find("\n", m.start())]
        registry = not re.search(r"@(?:file:|link:|portal:|workspace:|patch:|git|https?:)", header)
        out.append(_dep(m.group(1), "npm", file, lines.at(m.start()), m.group(2), registry))
    return out


_PNPM_KEY = re.compile(r"^  ['\"]?/?((?:@[^@/\s'\"]+/)?[^@/\s'\"(]+)[@/]([0-9][^\s'\"():]*)", re.M)


def parse_pnpm_lock(text: str, file: str) -> list[Dependency]:
    start = re.search(r"^packages:\s*$", text, re.M)
    if not start:
        return []
    end = re.search(r"^\S", text[start.end():], re.M)
    body_end = start.end() + end.start() if end else len(text)
    lines = Lines(text)
    return [_dep(m.group(1), "npm", file, lines.at(m.start()), m.group(2))
            for m in _PNPM_KEY.finditer(text, start.end(), body_end)]


def parse_toml_lock(text: str, file: str) -> list[Dependency]:
    """poetry.lock and uv.lock: a [[package]] table each, with name, version and where it came from."""
    lines, out = Lines(text), []
    packages = tomllib.loads(text).get("package", [])
    for pkg in packages if isinstance(packages, list) else []:
        name, version = (pkg.get("name"), pkg.get("version")) if isinstance(pkg, dict) else (None, None)
        if not isinstance(name, str) or not isinstance(version, str) or not name or not version:
            continue
        source = pkg.get("source") or {}
        if not source:
            registry = True
        elif not isinstance(source, dict):
            registry = False
        elif "type" in source:                                   # poetry: git | directory | file | url | legacy
            registry = source["type"] in ("legacy", "pypi", "supplemental")
        else:                                                    # uv: registry | git | path | editable | virtual | url
            registry = "registry" in source
        out.append(_dep(name, "pypi", file, lines.of(f'name = "{name}"', f'version = "{version}"'), version, registry))
    return out


def parse_pipfile_lock(text: str, file: str) -> list[Dependency]:
    doc, lines, out = _object(text), Lines(text), []
    for section in ("default", "develop"):
        for name, meta in _table(doc.get(section)).items():
            version = str(_table(meta).get("version", ""))
            if version.startswith("=="):
                out.append(_dep(name, "pypi", file, lines.of(f'"{name}"'), version[2:]))
    return out


PARSERS = {"package-lock.json": parse_package_lock, "npm-shrinkwrap.json": parse_package_lock,
           "yarn.lock": parse_yarn_lock, "pnpm-lock.yaml": parse_pnpm_lock, "poetry.lock": parse_toml_lock,
           "uv.lock": parse_toml_lock, "Pipfile.lock": parse_pipfile_lock}


def parse_lockfile(path: Path, display: str, text: str) -> list[Dependency]:
    return PARSERS[path.name](text, display)
