from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("low", "medium", "high", "critical")


def rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass(frozen=True)
class LockEntry:
    """What a lockfile states about one entry besides its name and version. Only the SBOM export reads it."""
    origin: str = ""                          # the URL it is installed from, as written (it may hold a credential)
    files: tuple[tuple[str, str, str], ...] = ()          # (file or URL, "" when not named; algorithm; hex digest)
    requires: tuple[tuple[str, str], ...] | None = None   # (name, version) of what it needs; None: not stated
    by_project: bool = False                  # the lockfile says that the project itself requires it


@dataclass(frozen=True)
class Dependency:
    name: str
    ecosystem: str  # "pypi" | "npm"
    file: str
    line: int
    from_registry: bool = True  # False for git / file / workspace / URL specs
    version: str | None = None  # exact version when pinned or locked
    direct: bool = True         # False: found only in a lockfile (a dependency of a dependency, or locked)
    private_registry: str | None = None  # host of the index that replaces PyPI / npm for it (--index-url, .npmrc)
    lock: LockEntry = field(default=LockEntry(), compare=False, repr=False)   # not part of the JSON output


@dataclass
class PackageInfo:
    exists: bool
    created: datetime | None = None
    releases: int = 0
    weekly_downloads: int | None = None
    install_scripts: list[str] = field(default_factory=list)
    error: str | None = None
    evidence: str = ""          # what the registry answered, for a package it does not list


@dataclass
class Finding:
    severity: str
    category: str  # dependency | secret | code | config
    title: str
    file: str
    line: int
    detail: str = ""
    fix: str = ""
    subject: str = ""  # package name, masked secret or matched snippet
    rule: str = ""
    confidence: str = ""  # confirmed: a registry or OSV.dev says so · strong: a distinctive key format ·
                          # heuristic: a name resemblance or a line pattern, worth a human look
    evidence: str = ""
