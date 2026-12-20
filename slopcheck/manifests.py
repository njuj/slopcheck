"""Read dependency names out of requirements files, pyproject.toml and package.json."""

from __future__ import annotations

import re
import tomllib
import urllib.parse
from dataclasses import replace
from pathlib import Path

from .lockfiles import Lines, _object, _table
from .model import Dependency

# PEP 508 name at the start of a requirement; everything after (extras, specifiers, markers, URL) is ignored.
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_DIRECT_REF = re.compile(r"\s*(?:\[[^\]]*\])?\s*@")
_NON_REGISTRY_NPM = ("file:", "link:", "workspace:", "portal:", "git", "http:", "https:", "github:", "npm:")
_GITHUB_SHORTHAND = re.compile(r"^[\w.-]+/[\w.-]+")  # "user/repo#tag"
NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
PUBLIC_REGISTRIES = {"pypi.org", "pypi.python.org", "registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com"}
_INDEX_URL = re.compile(r"^\s*(?:-i|--index-url)(?:\s+|\s*=\s*)(\S+)")
_NPMRC_REGISTRY = re.compile(r"^\s*(?:(@[^:=\s]+):)?registry\s*=\s*(\S+)")


def _host(url: str) -> str:
    return urllib.parse.urlsplit(url).hostname or url


def is_requirements_file(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(".txt") and (name.startswith("requirements") or path.parent.name == "requirements")


_PIN = re.compile(r"==\s*([0-9][\w.+!-]*)\s*(?:[;,#]|$)")
_NPM_EXACT = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:[-+][\w.+-]*)?)$")


def pinned_version(spec: str) -> str | None:
    m = _PIN.search(spec.split("#", 1)[0].strip())
    return m.group(1) if m and "*" not in m.group(1) else None


def parse_requirement(spec: str) -> tuple[str, bool] | None:
    """(name, comes-from-registry) for one PEP 508 string, or None if it names no package."""
    spec = spec.split("#", 1)[0].strip()
    if not spec or spec.startswith(("-", "git+", "http:", "https:", "file:", ".", "/")):
        return None
    m = _REQ_NAME.match(spec)
    if not m:
        return None
    direct_reference = _DIRECT_REF.match(spec, m.end())  # "name[extra] @ https://…" is not fetched from PyPI
    return m.group(1), direct_reference is None


def parse_requirements(text: str, file: str) -> list[Dependency]:
    deps, index = [], None
    for lineno, line in enumerate(text.splitlines(), 1):
        option = _INDEX_URL.match(line)
        if option and _host(option.group(1)) not in PUBLIC_REGISTRIES:
            index = _host(option.group(1))           # pip reads --index-url wherever it stands in the file
        parsed = parse_requirement(line)
        if parsed:
            deps.append(Dependency(parsed[0], "pypi", file, lineno, parsed[1], version=pinned_version(line)))
    return [replace(d, private_registry=index) for d in deps] if index else deps


def npm_registries(text: str) -> dict[str, str]:
    """{"@scope" or "" for the default: registry host} from an .npmrc."""
    return {m.group(1) or "": _host(m.group(2)) for line in text.splitlines() if (m := _NPMRC_REGISTRY.match(line))}


def _strings(value) -> list[str]:
    return [s for s in value if isinstance(s, str)] if isinstance(value, list) else []


def parse_pyproject(text: str, file: str) -> list[Dependency]:
    doc, lines = tomllib.loads(text), Lines(text)
    project = _table(doc.get("project"))
    specs = _strings(project.get("dependencies"))
    for group in _table(project.get("optional-dependencies")).values():
        specs += _strings(group)
    for group in _table(doc.get("dependency-groups")).values():  # PEP 735
        specs += _strings(group)
    deps = []
    for spec in specs:
        parsed = parse_requirement(spec)
        if parsed:
            deps.append(Dependency(parsed[0], "pypi", file, lines.word(parsed[0]), parsed[1],
                                   version=pinned_version(spec)))
    poetry = _table(_table(doc.get("tool")).get("poetry"))
    tables = [_table(poetry.get("dependencies")), _table(poetry.get("dev-dependencies"))]
    tables += [_table(_table(g).get("dependencies")) for g in _table(poetry.get("group")).values()]
    for table in tables:
        for name, value in table.items():
            if name.lower() == "python":
                continue
            local = isinstance(value, dict) and any(k in value for k in ("git", "path", "url"))
            deps.append(Dependency(name, "pypi", file, lines.word(name), not local))
    return deps


def parse_package_json(text: str, file: str) -> list[Dependency]:
    doc, lines = _object(text), Lines(text)
    deps = []
    for section in NPM_SECTIONS:
        for name, version in _table(doc.get(section)).items():
            version = str(version)
            from_registry = not (version.startswith(_NON_REGISTRY_NPM) or _GITHUB_SHORTHAND.match(version))
            exact = _NPM_EXACT.match(version.strip())
            deps.append(Dependency(name, "npm", file, lines.word(f'"{name}"'), from_registry,
                                   version=exact.group(1) if exact else None))
    return deps


def parse_manifest(path: Path, display: str, text: str) -> list[Dependency]:
    if path.name == "package.json":
        return parse_package_json(text, display)
    if path.name == "pyproject.toml":
        return parse_pyproject(text, display)
    if is_requirements_file(path):
        return parse_requirements(text, display)
    return []


def is_manifest(path: Path) -> bool:
    return path.name in ("package.json", "pyproject.toml") or is_requirements_file(path)
