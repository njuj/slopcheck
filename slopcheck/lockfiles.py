"""Read the exact installed versions out of lockfiles: npm, yarn, pnpm, poetry, uv and Pipenv.

A lockfile lists every package that gets installed, the dependencies of dependencies included, so these
are what the known-malware and known-vulnerability checks run on.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import json
import re
import tomllib
from pathlib import Path

from .model import Dependency, LockEntry
from .names import canonical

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


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _dep(name, ecosystem, file, line, version, from_registry=True, lock=LockEntry()):
    return Dependency(name, ecosystem, file, line, from_registry, version=version, direct=False, lock=lock)


DIGEST_BYTES = {"md5": 16, "sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}


def _sri(integrity) -> tuple:
    """`sha512-<base64>` (npm, yarn, pnpm; several are separated by spaces) as hex. A malformed one is not a hash."""
    out = []
    for item in integrity.split() if isinstance(integrity, str) else []:
        algorithm, _, value = item.partition("-")
        try:
            digest = base64.b64decode(value.partition("?")[0], validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(digest) == DIGEST_BYTES.get(algorithm):
            out.append(("", algorithm, digest.hex()))
    return tuple(out)


def _hex_hash(where, value) -> tuple:
    """`sha256:<hex>` (poetry, uv, Pipenv)."""
    algorithm, _, digest = value.partition(":") if isinstance(value, str) else ("", "", "")
    if algorithm in DIGEST_BYTES and re.fullmatch("[0-9a-fA-F]{%d}" % (2 * DIGEST_BYTES[algorithm]), digest):
        return ((where if isinstance(where, str) else "", algorithm, digest.lower()),)
    return ()


MAX_NPM_DEPTH = 64       # node_modules inside node_modules; relations of an entry nested deeper are "not stated"
MAX_NPM_KEY = 2048


def _npm_requires(key: str, meta: dict, packages: dict, sections: tuple) -> tuple | None:
    """What `key` needs, found the way Node finds it: its own node_modules, then each folder above."""
    folders, folder = [], key
    while len(folder) <= MAX_NPM_KEY and len(folders) < MAX_NPM_DEPTH:
        folders.append(folder + "/node_modules/" if folder else "node_modules/")
        if not folder:
            break
        folder = folder.rpartition("node_modules/" if "node_modules/" in folder else "/")[0].rstrip("/")
    else:
        return None
    out = []
    for name in dict.fromkeys(n for s in sections for n in _table(meta.get(s))):
        found = next((packages[f + name] for f in folders if f + name in packages), None)
        # nothing there: an optional or peer dependency that was not installed. A link is the project's own code.
        if isinstance(found, dict) and not found.get("link") and isinstance(found.get("version"), str):
            real = found.get("name") or name
            if isinstance(real, str):
                out.append((real, found["version"]))
    return tuple(out)


_NPM_NEEDS = ("dependencies", "optionalDependencies", "peerDependencies")


def parse_package_lock(text: str, file: str, gaps: list | None = None) -> list[Dependency]:
    doc, lines, out = _object(text), Lines(text), []
    gaps = [] if gaps is None else gaps
    packages = doc.get("packages")
    if isinstance(packages, dict):                            # lockfileVersion 2 and 3
        # a key outside node_modules is the project itself or one of its workspaces
        wanted = {need for key, meta in packages.items() if "node_modules/" not in key and isinstance(meta, dict)
                  for need in _npm_requires(key, meta, packages, (*_NPM_NEEDS, "devDependencies")) or ()}
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or meta.get("link") or "node_modules/" not in key:
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[1]
            version = meta.get("version")
            resolved = str(meta.get("resolved") or "")
            registry = not resolved or resolved.startswith("https://registry.") or "/-/" in resolved
            if version and isinstance(name, str) and isinstance(version, str):
                lock = LockEntry(resolved, _sri(meta.get("integrity")), _npm_requires(key, meta, packages, _NPM_NEEDS),
                                 (name, version) in wanted)
                out.append(_dep(name, "npm", file, lines.of(f'"{key}"'), version, registry, lock))
            else:
                gaps.append(key)
        return out

    # lockfileVersion 1: nested "dependencies", walked with a stack because the nesting is the file's to choose
    stated = "requires" in doc           # npm 5.0 did not write the relations
    scope: dict[str, list] = {}          # name: the entries visible from here, the nearest one last

    def enter(table):
        items = [(n, m, *_npm_v1_name(n, str(m["version"]))) for n, m in table.items()
                 if isinstance(m, dict) and m.get("version")]
        gaps.extend(n for n, m in table.items() if not isinstance(m, dict) or not m.get("version"))
        for n, _, real, version in items:
            scope.setdefault(n, []).append((real, version))
        return items, iter(items)

    stack = [enter(_table(doc.get("dependencies")))]
    while stack:
        for name, meta, real, version in stack[-1][1]:
            registry = not version.startswith(("file:", "git", "http", "github:", "link:"))
            line = lines.of(f'"{name}"', f'"{meta["version"]}"')
            stack.append(enter(_table(meta.get("dependencies"))))
            needs = tuple(scope[n][-1] for n in _table(meta.get("requires")) if scope.get(n)) if stated else None
            out.append(_dep(real, "npm", file, line, version, registry,
                            LockEntry(str(meta.get("resolved") or ("" if registry else version)),
                                      _sri(meta.get("integrity")), needs)))
            break
        else:
            for name, *_ in stack.pop()[0]:
                scope[name].pop()
    return out


def _npm_v1_name(name: str, version: str) -> tuple[str, str]:
    """An alias is written `"version": "npm:real-name@1.2.3"`: the package installed is the real one."""
    real, _, exact = version[4:].rpartition("@") if version.startswith("npm:") else ("", "", "")
    return (real, exact) if real else (name, version)


# One way to match each indented line: `[ \t]+[^\n]*` could split the indent of every line N ways, and an entry
# without a version line then took exponential time (14 lines: 30 s).
_YARN_ENTRY = re.compile(r'^"?((?:@[^@/\s"]+/)?[^@\s",]+)@[^\n]*:\n(?:[ \t][^\n]*\n)*?[ \t]+version:?\s+"?([^"\s]+)"?',
                         re.M)


_YARN_HEADER = re.compile(r"^[^\s#][^\n]*:$", re.M)
# `foo "npm:real@^1"` (classic) and `foo@npm:real@^1`: foo is an alias, `real` is what gets installed
_YARN_ALIAS = re.compile(r"@npm:((?:@[^@/\s\"]+/)?[^@/\s\",]+)@")
_NEED = re.compile(r"""['"]?((?:@[^@/\s'"]+/)?[^@/\s'":]+)['"]?:?\s+(\S.*)""")


def _entry_body(text: str, start: int, end: int, indent: str) -> list[str]:
    """The lines under an entry's header: those indented by at least `indent`."""
    out = []
    pos = text.find("\n", start, end) + 1
    while pos and text.startswith(indent, pos, end):
        stop = text.find("\n", pos, end)
        out.append(text[pos:stop if stop >= 0 else end])
        pos = stop + 1
    return out


def _field(body: list[str], indent: str, name: str) -> str:
    return next((line[len(indent) + len(name):].strip(" :\"'") for line in body if line.startswith(indent + name)), "")


def _needs(body: list[str], indent: str) -> list[tuple[str, str]]:
    """(name, range or version) under `dependencies:` and `optionalDependencies:` of a yarn or pnpm entry."""
    out, inside = [], False
    for line in body:
        if line.startswith(indent + "  "):
            m = _NEED.match(line.strip()) if inside else None
            if m:
                out.append((m.group(1), m.group(2).strip("'\"")))
        else:
            inside = line.strip() in ("dependencies:", "optionalDependencies:")
    return out


def parse_yarn_lock(text: str, file: str, gaps: list | None = None) -> list[Dependency]:
    lines, found, by_spec = Lines(text), [], {}
    for m in _YARN_ENTRY.finditer(text):
        header = text[m.start():text.find("\n", m.start())]
        alias = _YARN_ALIAS.search(header)
        name = alias.group(1) if alias else m.group(1)
        found.append((m, header, name))
        for spec in header.rstrip(":").replace('"', "").split(","):
            by_spec[spec.strip()] = (name, m.group(2))
    if gaps is not None:
        read = {m.start() for m, _, _ in found}
        gaps += [h.group()[:200] for h in _YARN_HEADER.finditer(text)
                 if h.start() not in read and h.group() != "__metadata:"]
    out = []
    for m, header, name in found:
        registry = not re.search(r"@(?:file:|link:|portal:|workspace:|patch:|git|https?:)", header)
        body = _entry_body(text, m.start(), len(text), "  ")
        needs = [by_spec.get(f"{n}@{r}") or by_spec.get(f"{n}@npm:{r}") for n, r in _needs(body, "  ")]
        # yarn locks every dependency: one that is not found means this file was not understood, so state nothing
        lock = LockEntry(_field(body, "  ", "resolved "), _sri(_field(body, "  ", "integrity ")),
                         None if None in needs else tuple(dict.fromkeys(needs)))
        out.append(_dep(name, "npm", file, lines.at(m.start()), m.group(2), registry, lock))
    return out


# the version ends at "_" or "(": pnpm adds the peers it was resolved with (`1.2.3_react@17.0.0`, `1.2.3(react@17.0.0)`)
_PNPM_KEY = re.compile(r"^  ['\"]?/?((?:@[^@/\s'\"]+/)?[^@/\s'\"(]+)[@/]([0-9][^\s'\"():_]*)", re.M)
_PNPM_ANY_KEY = re.compile(r"^  [^\s#][^\n]*", re.M)
_PNPM_VERSION = re.compile(r"[0-9][^\s'\"():_]*")


def _pnpm_section(text: str, name: str) -> tuple[int, int] | None:
    start = re.search(rf"^{name}:\s*$", text, re.M)
    if not start:
        return None
    end = re.compile(r"^\S", re.M).search(text, start.end())
    return start.end(), end.start() if end else len(text)


def parse_pnpm_lock(text: str, file: str, gaps: list | None = None) -> list[Dependency]:
    section = _pnpm_section(text, "packages")
    if not section:
        return []
    lines, entries = Lines(text), list(_PNPM_KEY.finditer(text, *section))
    if gaps is not None:
        read = {m.start() for m in entries}
        gaps += [k.group().strip()[:200] for k in _PNPM_ANY_KEY.finditer(text, *section) if k.start() not in read]
    known = {m.groups() for m in entries}
    snapshots = _pnpm_section(text, "snapshots")          # lockfile version 9 keeps the relations there
    needs: dict[tuple, dict | None] = {}
    for m in _PNPM_KEY.finditer(text, *snapshots) if snapshots else entries:
        for name, value in _needs(_entry_body(text, m.start(), len(text), "    "), "    "):
            if value.startswith("link:"):
                continue                                  # the project's own workspace
            exact = _PNPM_VERSION.match(value)
            alias = _PNPM_KEY.match("  " + value)
            need = (name, exact.group()) if exact else alias.groups() if alias else None
            table = needs.setdefault(m.groups(), {})
            if need not in known:
                needs[m.groups()] = None                  # not understood: state nothing about this entry
            elif table is not None:
                table[need] = None
        needs.setdefault(m.groups(), {})
    out = []
    for m in entries:
        body = "\n".join(_entry_body(text, m.start(), len(text), "    "))
        integrity = re.search(r"\bintegrity: ['\"]?([^\s,}'\"]+)", body)
        tarball = re.search(r"\btarball: ['\"]?([^\s,}'\"]+)", body)
        stated = needs.get(m.groups())
        lock = LockEntry(tarball.group(1) if tarball else "", _sri(integrity.group(1)) if integrity else (),
                         None if stated is None else tuple(stated))
        out.append(_dep(m.group(1), "npm", file, lines.at(m.start()), m.group(2), lock=lock))
    return out


def _toml_requires(pkg: dict, versions: dict) -> tuple | None:
    """poetry: `[package.dependencies]` maps a name to a range. uv: lists of {name, version when ambiguous}."""
    tables = [pkg.get("dependencies")]
    for extra in ("optional-dependencies", "dev-dependencies"):                  # uv
        tables += _table(pkg.get(extra)).values()
    out = {}
    for table in tables:
        for item in table if isinstance(table, (dict, list)) else ():
            name, version = (item.get("name"), item.get("version")) if isinstance(item, dict) else (item, None)
            if not isinstance(name, str):
                return None
            locked = versions.get(canonical(name, "pypi"), [])
            if version not in locked:
                if len(locked) > 1:
                    return None                           # the lockfile does not say which of them
                if not locked:
                    continue                              # not locked: optional, or for another platform
                version = locked[0]
            out[name, version] = None
    return tuple(out)


def parse_toml_lock(text: str, file: str, gaps: list | None = None) -> list[Dependency]:
    """poetry.lock and uv.lock: a [[package]] table each, with name, version and where it came from."""
    lines, out, versions = Lines(text), [], {}
    doc = tomllib.loads(text)
    packages = [p for p in _list(doc.get("package")) if isinstance(p, dict)]
    for pkg in packages:
        if isinstance(pkg.get("name"), str) and isinstance(pkg.get("version"), str):
            versions.setdefault(canonical(pkg["name"], "pypi"), []).append(pkg["version"])
    old_files = _table(_table(doc.get("metadata")).get("files"))                 # poetry 1.2 and older
    for pkg in packages:
        name, version = pkg.get("name"), pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or not name or not version:
            if gaps is not None:
                gaps.append(str(name))                    # uv leaves out the version of a project that computes it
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
        source = _table(source)
        files = _list(pkg.get("files")) + [pkg.get("sdist")] + _list(pkg.get("wheels"))
        if len(versions[canonical(name, "pypi")]) == 1:
            files += _list(old_files.get(name))
        origin = next((str(source[k]) for k in ("url", "registry", "git") if source.get(k)), "")
        if source.get("type") == "git":
            origin = f"git+{origin}@{source.get('resolved_reference') or ''}"
        elif "git" in source:                             # uv: https://host/repo?rev=main#<commit>
            origin = "git+" + origin
        lock = LockEntry(origin, tuple(h for f in files if isinstance(f, dict)
                                       for h in _hex_hash(f.get("url") or f.get("file"), f.get("hash"))),
                         _toml_requires(pkg, versions), "." in (source.get("editable"), source.get("virtual")))
        out.append(_dep(name, "pypi", file, lines.of(f'name = "{name}"', f'version = "{version}"'), version, registry,
                        lock))
    return out


def parse_pipfile_lock(text: str, file: str, gaps: list | None = None) -> list[Dependency]:
    doc, lines, out = _object(text), Lines(text), []
    for section in ("default", "develop"):
        for name, meta in _table(doc.get(section)).items():
            version = str(_table(meta).get("version", ""))
            if version.startswith("=="):
                files = tuple(h for value in _list(_table(meta).get("hashes")) for h in _hex_hash("", value))
                out.append(_dep(name, "pypi", file, lines.of(f'"{name}"'), version[2:], lock=LockEntry(files=files)))
            elif gaps is not None:
                gaps.append(name)
    return out


PARSERS = {"package-lock.json": parse_package_lock, "npm-shrinkwrap.json": parse_package_lock,
           "yarn.lock": parse_yarn_lock, "pnpm-lock.yaml": parse_pnpm_lock, "poetry.lock": parse_toml_lock,
           "uv.lock": parse_toml_lock, "Pipfile.lock": parse_pipfile_lock}


def parse_lockfile(path: Path, display: str, text: str, gaps: list | None = None) -> list[Dependency]:
    """`gaps` receives the name of every entry that has no exact version to read."""
    return PARSERS[path.name](text, display, gaps)
