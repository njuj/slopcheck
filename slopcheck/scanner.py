"""Walk a project, collect dependencies and source lines, and produce findings."""

from __future__ import annotations

import fnmatch
import json
import os
import stat
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import deps as dep_checks
from . import osv
from .lockfiles import is_lockfile, parse_lockfile
from .manifests import PUBLIC_REGISTRIES, is_manifest, npm_registries, parse_manifest
from .model import Dependency, Finding, rank
from .names import is_popular
from .registry import Registry
from .rules import JS, PY, redact, scan_line
from .sbom import parse_sbom, some

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", ".env", "__pycache__", "dist", "build",
             ".next", ".nuxt", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages",
             "vendor", "coverage", ".idea", ".vscode", "out", "target"}
SOURCE_SUFFIXES = set(PY) | set(JS) | {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties",
                                       ".sh", ".ps1", ".tf", ".xml", ".php", ".rb", ".go", ".java", ".cs", ".kt"}
MAX_FILE_BYTES = 1_000_000              # source files: bigger ones are generated or minified
MAX_DEPENDENCY_FILE_BYTES = 64_000_000  # manifests and lockfiles: a 1,700-package package-lock is about 1 MB
NOT_CHECKED = {"parse-error", "registry-unavailable", "osv-unavailable"}


@dataclass
class Report:
    root: str
    files_scanned: int = 0
    dependencies: list[Dependency] = field(default_factory=list)
    locked: list[Dependency] = field(default_factory=list)   # every package a lockfile pins
    findings: list[Finding] = field(default_factory=list)
    online: bool = True
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (file, reason): files that were not read
    gaps: list[tuple[str, str]] = field(default_factory=list)     # (file, reason): what `locked` may lack (for --sbom)

    def worst(self) -> str | None:
        return max((f.severity for f in self.findings), key=rank, default=None)

    @property
    def complete(self) -> bool:
        return not self.skipped and not any(f.rule in NOT_CHECKED for f in self.findings)


def is_env_file(path: Path) -> bool:
    return path.name == ".env" or (path.name.startswith(".env.") and not path.name.endswith((".example", ".sample",
                                                                                              ".template", ".dist")))


def _excluded(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*") for p in patterns)


class TooLarge(Exception):
    pass


def _unread(e: OSError | TooLarge) -> str:
    return str(e) if isinstance(e, TooLarge) else f"could not read: {e.strerror or e}"


def _kind(path: Path) -> str:
    """'dir', 'file', or why the walk leaves it alone. A Windows junction is a link too: os.walk follows it,
    and one pointing at its own parent made every file appear 31 times."""
    try:
        st = os.lstat(path)
    except OSError as e:
        return _unread(e)
    junction = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)    # Windows only
    if stat.S_ISLNK(st.st_mode) or junction and getattr(st, "st_reparse_tag", 0) == junction:
        return "link, not followed"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    return "file" if stat.S_ISREG(st.st_mode) else "not a regular file"


def iter_files(root: Path, exclude: list[str], skipped: list | None = None):
    """(path, relative path) of every regular file under `root`. Links, devices and FIFOs are not opened; with
    `skipped`, they are listed there with the reason."""
    def unreadable(e: OSError) -> None:                 # os.walk says nothing about a folder it cannot list
        if skipped is not None:
            skipped.append((Path(e.filename).relative_to(root).as_posix(), _unread(e)))

    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        kinds = {}
        for name in sorted(set(d for d in dirnames if d not in SKIP_DIRS) | set(filenames)):
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if _excluded(rel, exclude):
                continue
            kinds[name] = _kind(Path(dirpath, name))
            if kinds[name] not in ("dir", "file") and skipped is not None:
                skipped.append((rel, kinds[name]))
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and kinds.get(d) == "dir")
        for name in sorted(filenames):
            if kinds.get(name) == "file":
                yield Path(dirpath, name), name if rel_dir == "." else f"{rel_dir}/{name}"


def _gitignore_covers(root: Path, rel: str) -> bool:
    """Good-enough .gitignore matching for the one question we ask: is this .env file ignored?"""
    name = Path(rel).name
    for gitignore in (root / ".gitignore", root / Path(rel).parent / ".gitignore"):
        if not gitignore.is_file():
            continue
        for raw in (_read_text(gitignore) or "").splitlines():
            pattern = raw.strip()
            if not pattern or pattern.startswith(("#", "!")):
                continue
            pattern = pattern.lstrip("/").rstrip("/")
            if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(rel, f"**/{pattern}"):
                return True
    return False


def _read_bytes(path: Path, limit: int) -> bytes:
    with open(path, "rb") as f:
        # f.read(limit + 1) would allocate the whole limit for every small file; the bound on what is read
        # still holds if the file grows after the fstat
        raw = f.read(min(os.fstat(f.fileno()).st_size, limit) + 1)
    if len(raw) > limit:
        raise TooLarge(f"larger than {limit // 1_000_000} MB")
    return raw


def _read_text(path: Path, skipped: list | None = None, rel: str = "") -> str | None:
    """A text file of up to MAX_FILE_BYTES; None for anything else. With `skipped`, a file that could not be read
    is listed there (a binary file is not: it is not text)."""
    try:
        raw = _read_bytes(path, MAX_FILE_BYTES)
    except (OSError, TooLarge) as e:
        if skipped is not None:
            skipped.append((rel, _unread(e)))
        return None
    if b"\0" in raw[:1024]:
        return None
    return raw.decode("utf-8", errors="replace")


def _notebook_lines(text: str) -> list[str]:
    """Code cells of a Jupyter notebook, so line rules see source rather than JSON."""
    try:
        cells = json.loads(text).get("cells", [])
    except (ValueError, AttributeError, RecursionError):
        return text.splitlines()
    lines = []
    for cell in cells if isinstance(cells, list) else []:
        source = cell.get("source", []) if isinstance(cell, dict) else []
        lines += ("".join(map(str, source)) if isinstance(source, list) else str(source)).splitlines()
    return lines


def scan_code(path: Path, rel: str, skipped: list | None = None) -> list[Finding]:
    suffix = ".env" if is_env_file(path) else path.suffix.lower()
    if suffix not in SOURCE_SUFFIXES and suffix != ".env":
        return []
    text = _read_text(path, skipped, rel)
    if text is None:
        return []
    lines = _notebook_lines(text) if suffix == ".ipynb" else text.splitlines()
    out = []
    for lineno, line in enumerate(lines, 1):
        for rule, subject in scan_line(line, suffix):
            matched = rule.pattern.search(line).group(0)
            out.append(Finding(rule.severity, rule.category, rule.title, rel, lineno, fix=rule.fix, subject=subject,
                               rule=rule.id, confidence=rule.confidence, evidence=redact(matched)[:200]))
    return out


def _parse(path: Path, rel: str, report: Report, kind: str) -> None:
    try:
        raw = _read_bytes(path, MAX_DEPENDENCY_FILE_BYTES)
        # PowerShell 5.1 writes `slopcheck --sbom ... > bom.json` as UTF-16
        text = raw.decode(json.detect_encoding(raw) if kind == "SBOM" else "utf-8", errors="replace")
        text = text.replace("\r\n", "\n").replace("\r", "\n")   # what read_text() did: the parsers expect \n
        if kind == "manifest":
            report.dependencies += parse_manifest(path, rel, text)
        elif kind == "SBOM":
            found, notes = parse_sbom(text, rel)
            report.dependencies += found                 # it does not say who chose a package: check every name
            report.skipped += [(rel, note) for note in notes]
        else:
            unread = []
            report.locked += parse_lockfile(path, rel, text, unread)
            if unread:
                report.gaps.append((rel, f"{len(unread)} entries without an exact version, left out: {some(unread)}"))
    except (ValueError, OSError, RecursionError, TooLarge) as e:  # broken JSON / TOML, nested past the limit
        if isinstance(e, (OSError, TooLarge)):                    # not read at all, like any other skipped file
            report.skipped.append((rel, _unread(e)))
            reason = _unread(e)
        else:
            reason = "nested too deeply" if isinstance(e, RecursionError) else str(e)
        report.findings.append(Finding("low", "config", f"could not parse {kind}", rel, 1, reason,
                                       rule="parse-error", confidence="confirmed", evidence=reason))


def scan(root: Path, *, online: bool = True, exclude: list[str] | None = None,
         registry: Registry | None = None, osv_client: "osv.OSV | None" = None) -> Report:
    """`root` is a project directory, or one CycloneDX or SPDX JSON file."""
    root = root.resolve()
    exclude = exclude or []
    report = Report(root=str(root), online=online)
    npmrc = {}
    if root.is_file():
        _parse(root, root.name, report, "SBOM")
        report.files_scanned = 1
    for path, rel in iter_files(root, exclude, report.skipped) if root.is_dir() else ():
        dependency_file = is_manifest(path) or is_lockfile(path)
        if dependency_file:
            _parse(path, rel, report, "manifest" if is_manifest(path) else "lockfile")
        elif path.name == ".npmrc":
            npmrc[Path(rel).parent.as_posix()] = npm_registries(_read_text(path, report.skipped, rel) or "")
        report.files_scanned += 1
        if is_env_file(path):
            if _gitignore_covers(root, rel):
                continue  # an ignored .env is exactly where secrets belong
            report.findings.append(Finding("high", "config", ".env file not in .gitignore", rel, 1,
                                           "one `git add .` away from publishing every secret in it",
                                           "add `.env` to .gitignore and commit a `.env.example` instead",
                                           rule="env-not-ignored", confidence="heuristic",
                                           evidence="no .gitignore pattern next to it or at the root matches it"))
        # a lockfile over 1 MB is still parsed above; leaving it out of the secret scan is not a gap
        report.findings += scan_code(path, rel, None if dependency_file else report.skipped)

    # a source file that was not read hides no dependency; a link, a folder or a dependency file can
    report.gaps += [(rel, reason) for rel, reason in report.skipped if is_manifest(Path(rel)) or is_lockfile(Path(rel))
                    or Path(rel).suffix.lower() not in SOURCE_SUFFIXES]

    # npm installs from the registry the .npmrc beside package.json (or at the root) names for the package's scope
    for i, d in enumerate(report.dependencies):
        config = npmrc.get(Path(d.file).parent.as_posix()) or npmrc.get(".") or {}
        host = config.get(d.name.split("/")[0] if d.name.startswith("@") else "") or config.get("")
        if d.ecosystem == "npm" and host and host not in PUBLIC_REGISTRIES:
            report.dependencies[i] = replace(d, private_registry=host)

    # a direct dependency without a pinned version takes the version its lockfile installs; one the lockfile
    # takes from a path or git (the project itself, a workspace member) is not a registry package either
    locked = {}
    for d in report.locked:
        locked.setdefault((d.ecosystem, osv.canonical(d.name, d.ecosystem)), d)
    for i, d in enumerate(report.dependencies):
        lock = locked.get((d.ecosystem, osv.canonical(d.name, d.ecosystem)))
        if lock and not d.version:
            report.dependencies[i] = replace(d, version=lock.version, from_registry=d.from_registry and lock.from_registry)

    # popular packages are known to exist and to be what they claim: no need to ask the registry
    to_check = [d for d in report.dependencies if d.from_registry and not is_popular(d.name, d.ecosystem)]
    infos = (registry or Registry()).lookup_all(to_check) if online and to_check else {}
    for dep in report.dependencies:
        report.findings += dep_checks.assess(dep, infos.get((dep.ecosystem, dep.name)) if online else None)
    if online:
        advisories = osv.check(report.dependencies + report.locked, osv_client)
        # known malware says it all: drop the softer guesses ("similar to ...") about the same package
        malware = {f.subject for f in advisories if f.title == "known malicious package"}
        report.findings = [f for f in report.findings if not (f.category == "dependency" and f.subject in malware)]
        report.findings += advisories
    report.findings.sort(key=lambda f: (-rank(f.severity), f.category != "dependency", f.file, f.line))
    return report
