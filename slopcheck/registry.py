"""Read-only lookups against the public PyPI and npm registries."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from . import __version__
from .model import Dependency, PackageInfo

USER_AGENT = f"slopcheck/{__version__} (+https://github.com/njuj/slopcheck)"
INSTALL_HOOKS = ("preinstall", "install", "postinstall")
# The largest real answers seen: npm's abbreviated document for `next` (26 MB), PyPI's for grpcio-tools (10 MB).
MAX_ANSWER_BYTES = 64_000_000


def read_json(resp):
    """A JSON answer of at most MAX_ANSWER_BYTES; anything bigger or nested past Python's limit is a ValueError."""
    chunks, size = [], 0
    while chunk := resp.read(1 << 20):    # resp.read(n) would allocate all n bytes up front
        size += len(chunk)
        if size > MAX_ANSWER_BYTES:
            raise ValueError(f"answer larger than {MAX_ANSWER_BYTES // 1_000_000} MB")
        chunks.append(chunk)
    try:
        return json.loads(b"".join(chunks))
    except RecursionError:
        raise ValueError("answer nested too deeply") from None


def _table(value) -> dict:
    return value if isinstance(value, dict) else {}


def _parse_time(value) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"not a date: {value!r}")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def pypi_info(doc: dict) -> PackageInfo:
    releases = _table(doc).get("releases")
    if not isinstance(releases, dict):
        raise ValueError("unexpected answer from PyPI: no release list")
    files = [f for fs in releases.values() if isinstance(fs, list) for f in fs if isinstance(f, dict)]
    uploads = [f["upload_time_iso_8601"] for f in files if f.get("upload_time_iso_8601")]
    released = sum(1 for files in releases.values() if files)
    return PackageInfo(exists=released > 0, created=_parse_time(min(uploads, key=str)) if uploads else None,
                       releases=released, evidence="" if released else "PyPI lists no files for any release")


def npm_info(doc: dict, weekly_downloads: int | None) -> PackageInfo:
    """Works on both the full packument and the abbreviated (install-v1) one."""
    doc = _table(doc)
    versions, time = doc.get("versions"), _table(doc.get("time"))
    if not versions:
        # unpublished: the name is free to be re-registered. A document with neither is not an answer about it.
        if versions == {} or "unpublished" in time:
            return PackageInfo(exists=False, evidence="npm lists no versions, unpublished" if "unpublished" in time
                               else "npm lists no versions")
        raise ValueError("unexpected answer from npm: no version list")
    if not isinstance(versions, dict):
        raise ValueError("unexpected answer from npm: no version list")
    latest = _table(versions.get(_table(doc.get("dist-tags")).get("latest", "")))
    created = time.get("created")
    hooks = [h for h in INSTALL_HOOKS if h in _table(latest.get("scripts"))]
    if not hooks and latest.get("hasInstallScript"):
        hooks = ["install"]
    return PackageInfo(
        exists=True,
        created=_parse_time(created) if created else None,
        releases=len(versions),
        weekly_downloads=weekly_downloads if type(weekly_downloads) is int else None,
        install_scripts=hooks,
    )


# Abbreviated npm metadata is tiny but has no creation date. Packages with this many versions have
# clearly been around for a while, so the full (sometimes multi-MB) document isn't worth fetching.
MANY_VERSIONS = 20
NPM_ABBREVIATED = "application/vnd.npm.install-v1+json"


class Registry:
    def __init__(self, timeout: float = 10, workers: int = 16):
        self.timeout = timeout
        self.workers = workers

    def _get_json(self, url: str, accept: str = "application/json") -> dict | None:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return read_json(resp)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def lookup(self, dep: Dependency) -> PackageInfo:
        try:
            if dep.ecosystem == "pypi":
                url = f"https://pypi.org/pypi/{urllib.parse.quote(dep.name)}/json"
                doc = self._get_json(url)
                return pypi_info(doc) if doc is not None else PackageInfo(exists=False, evidence=f"{url}: 404")
            quoted = urllib.parse.quote(dep.name, safe="@")  # @scope/name -> @scope%2Fname
            url = f"https://registry.npmjs.org/{quoted}"
            doc = self._get_json(url, accept=NPM_ABBREVIATED)
            if doc is None:
                return PackageInfo(exists=False, evidence=f"{url}: 404")
            versions = _table(doc).get("versions")
            if not isinstance(versions, dict) or len(versions) < MANY_VERSIONS:
                # young-looking or unpublished: the creation date, or the unpublish record, is in the full document
                doc = self._get_json(url) or doc
            downloads = self._get_json(f"https://api.npmjs.org/downloads/point/last-week/{quoted}")
            return npm_info(doc, _table(downloads).get("downloads"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            return PackageInfo(exists=True, error=str(getattr(e, "reason", e)))

    def lookup_all(self, deps: list[Dependency]) -> dict[tuple[str, str], PackageInfo]:
        unique = {(d.ecosystem, d.name): d for d in deps}
        with ThreadPoolExecutor(self.workers) as pool:
            infos = pool.map(self.lookup, unique.values())
        return dict(zip(unique.keys(), infos))
