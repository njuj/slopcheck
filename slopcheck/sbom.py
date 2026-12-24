"""Write what the lockfiles pin as a CycloneDX 1.6 or SPDX 2.3 JSON document, and read such a document back.

The output depends only on the input: components are sorted by package URL, no random serial number (CycloneDX makes
`serialNumber` and `metadata.timestamp` optional), and the two values SPDX requires, a unique namespace and a creation
time, are a hash of the content and a fixed placeholder. SOURCE_DATE_EPOCH, when set, is used as the time in both.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from . import __version__
from .lockfiles import Lines, _list, _object, _table
from .manifests import PUBLIC_REGISTRIES
from .model import Dependency
from .osv import canonical

FORMATS = ("cyclonedx", "spdx")
CYCLONEDX_ALG = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
PROJECT = "project"                                 # the bom-ref of the scanned project; the others are package URLs
NOT_REGISTRY = "slopcheck:not-from-a-registry"      # a git, path or URL dependency: do not look its name up
INCOMPLETE = "INCOMPLETE INVENTORY"               # how the SPDX document comment starts then
UNNAMED_HASHES = "the lockfile states {} hashes without saying which file each belongs to; they are left out"
MAX_NESTING = 500           # of an imported document: json's own limit depends on the Python version and platform
_URL_SCHEMES = {"http", "https", "ssh", "git", "git+https", "git+http", "git+ssh", "git+git"}


# --- package URLs -----------------------------------------------------------------------------------------------

def _public_url(url: str) -> str:
    """`url` without its user, password and query, which can hold a token; "" for a path or anything else."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return ""
    if parts.scheme not in _URL_SCHEMES or not host:
        return ""
    commit = f"@{parts.fragment}" if re.fullmatch("[0-9a-f]{7,64}", parts.fragment) else ""
    return f"{parts.scheme}://{host}{port}{parts.path.rstrip('@')}{commit}"


def _exact_version(dep: Dependency) -> str | None:
    """package-lock v1 writes the URL of a git or file dependency where the version goes: that is not a version."""
    return None if not dep.from_registry and ":" in (dep.version or "") else dep.version


def _qualifier(dep: Dependency) -> tuple[str, str] | None:
    """Where the package comes from, when it is not the public registry a bare package URL stands for."""
    url = _public_url(dep.lock.origin)
    if not url:
        return None
    if not dep.from_registry:
        return "vcs_url" if url.startswith(("git", "ssh")) else "download_url", url
    if urlsplit(url).hostname in PUBLIC_REGISTRIES | {"files.pythonhosted.org"}:
        return None
    if dep.ecosystem == "pypi" or "/-/" in url:   # the host alone: an index path can hold a token (Gemfury's does)
        parts = urlsplit(url)
        return "repository_url", f"{parts.scheme}://{parts.hostname}" + (f":{parts.port}" if parts.port else "")
    return "download_url", url


def _quote(text: str, safe: str = "") -> str:
    return quote(text, safe=safe, errors="surrogatepass")


def purl(dep: Dependency) -> str:
    # The purl rules for PyPI: lower case, "_" becomes "-", a dot stays. npm names keep their case: old packages such
    # as JSONStream have upper case letters, and jsonstream is a different package.
    name = dep.name.lower().replace("_", "-") if dep.ecosystem == "pypi" else dep.name
    version, qualifier = _exact_version(dep), _qualifier(dep)
    return (f"pkg:{dep.ecosystem}/" + "/".join(map(_quote, name.split("/"))) +
            (f"@{_quote(version, ':')}" if version else "") +
            (f"?{qualifier[0]}={_quote(qualifier[1], ':/')}" if qualifier else ""))


def parse_purl(text) -> tuple[str, str, str | None, dict] | None:
    """(ecosystem, name, version, qualifiers) of an npm or PyPI package URL; None for anything else."""
    if not isinstance(text, str) or not text.startswith("pkg:"):
        return None
    rest, _, qualifiers = text[4:].partition("#")[0].partition("?")
    ecosystem, _, path = rest.lstrip("/").partition("/")
    name, at, version = path.rpartition("@")
    if not at or not name or "/" in version:        # no version; `@scope/name` is met unencoded in the wild
        name, version = path, ""
    name = unquote(name).strip("/")
    if ecosystem.lower() not in ("npm", "pypi") or not name:
        return None
    try:
        table = dict(parse_qsl(qualifiers, max_num_fields=50))
    except ValueError:
        table = {}
    return ecosystem.lower(), name, unquote(version) or None, table


# --- inventory --------------------------------------------------------------------------------------------------

@dataclass
class Component:
    dep: Dependency
    hashes: dict = field(default_factory=dict)      # (algorithm, hex digest): the file it belongs to, "" if not named
    requires: set | None = None                     # package URLs; None: the lockfile does not say

    def own_hashes(self) -> list[tuple[str, str]]:
        """The hashes, when they are all of one file: a wheel's hash says nothing about the sdist."""
        one_file = len(set(self.hashes.values())) == 1 and len({alg for alg, _ in self.hashes}) == len(self.hashes)
        return sorted(self.hashes) if one_file else []

    def file_hashes(self) -> list[tuple[str, str, str]]:
        return [] if self.own_hashes() else sorted((where, *h) for h, where in self.hashes.items() if where)

    def left_out(self) -> int:
        return 0 if self.own_hashes() else sum(not where for where in self.hashes.values())


def some(names: list[str]) -> str:
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def inventory(report) -> tuple[dict[str, Component], set[str], list[str]]:
    """{package URL: component}, the package URLs the project itself requires, and why the list is not complete."""
    found: dict[str, Component] = {}
    refs: dict[tuple, set] = {}                     # an entry of one lockfile, as `requires` names it: package URLs
    for d in report.locked:
        ref = purl(d)
        refs.setdefault((d.file, canonical(d.name, d.ecosystem), d.version), set()).add(ref)
        component = found.setdefault(ref, Component(d))
        for where, algorithm, digest in d.lock.files:
            if not component.hashes.get((algorithm, digest)):
                component.hashes[algorithm, digest] = _public_url(where) or where.replace("\\", "/").rpartition("/")[2]
    wanted, stating = set(), set()
    for d in report.locked:
        ref = purl(d)
        if d.lock.by_project:
            wanted.add(ref)
            stating.add(d.file)
        if d.lock.requires is not None:
            needs = set().union(*(refs.get((d.file, canonical(n, d.ecosystem), v), ()) for n, v in d.lock.requires))
            found[ref].requires = (found[ref].requires or set()) | needs

    locks: dict[tuple, set] = {}
    for d in report.locked:
        locks.setdefault((d.ecosystem, Path(d.file).parent), set()).add(canonical(d.name, d.ecosystem))
    unlocked: dict[str, list] = {}
    for d in report.dependencies:
        if not any(canonical(d.name, d.ecosystem) in locks.get((d.ecosystem, folder), ())
                   for folder in Path(d.file).parents):
            unlocked.setdefault(d.file, []).append(d.name)
    gaps = [f"{file}: not in a lockfile beside it or above it, so left out: {some(names)}"
            for file, names in unlocked.items()]
    gaps += [f"{file}: {reason}" for file, reason in report.gaps]
    gaps += [f"{f.file}: {f.title}: {f.detail}" for f in report.findings
             if f.rule == "parse-error" and f.file not in dict(report.gaps)]
    return found, wanted, sorted(set(gaps))


# --- export -----------------------------------------------------------------------------------------------------

def _source_date() -> str | None:
    """SOURCE_DATE_EPOCH (reproducible-builds.org) as an ISO time; ValueError when it is not a usable number."""
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if not raw:
        return None
    try:
        seconds = int(raw)
        if seconds < 0:
            raise ValueError
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        raise ValueError(f"SOURCE_DATE_EPOCH is not a time in seconds: {raw[:40]}") from None


def _cyclonedx(name: str, found: dict[str, Component], wanted: set, gaps: list[str], time: str | None) -> dict:
    components, graph = [], []
    for ref, c in sorted(found.items()):
        item = {"type": "library", "bom-ref": ref, "name": c.dep.name}
        if _exact_version(c.dep):
            item["version"] = c.dep.version
        if c.own_hashes():
            item["hashes"] = [{"alg": CYCLONEDX_ALG[alg], "content": digest} for alg, digest in c.own_hashes()]
        item["purl"] = ref
        files: dict[str, list] = {}
        for where, alg, digest in c.file_hashes():
            files.setdefault(where, []).append({"alg": CYCLONEDX_ALG[alg], "content": digest})
        if files:                                   # one distribution per wheel or sdist, each with its own hash
            item["externalReferences"] = [{"url": _quote(where, ":/%"), "type": "distribution", "hashes": hashes}
                                          for where, hashes in files.items()]
        properties = [{"name": NOT_REGISTRY, "value": "true"}] if not c.dep.from_registry else []
        if c.left_out():
            properties.append({"name": "slopcheck:hashes-left-out", "value": UNNAMED_HASHES.format(c.left_out())})
        if properties:
            item["properties"] = properties
        components.append(item)
        if c.requires is not None:                  # not listed: "unknown dependencies", in the specification's words
            graph.append({"ref": ref, "dependsOn": sorted(c.requires)})
    if wanted:
        graph.insert(0, {"ref": PROJECT, "dependsOn": sorted(wanted)})
    metadata = {**({"timestamp": time} if time else {}),
                "tools": {"components": [{"type": "application", "name": "slopcheck", "version": __version__}]},
                "component": {"type": "application", "bom-ref": PROJECT, "name": name}}
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": metadata,
           "components": components, "dependencies": graph}
    if gaps:
        metadata["properties"] = [{"name": "slopcheck:incomplete", "value": gap} for gap in gaps]
        doc["compositions"] = [{"aggregate": "incomplete", "assemblies": [PROJECT], "dependencies": [PROJECT]}]
    return doc


def _spdx(name: str, found: dict[str, Component], wanted: set, gaps: list[str], time: str | None) -> dict:
    ids = {ref: "SPDXRef-Package-" + hashlib.sha256(ref.encode()).hexdigest()[:32] for ref in found}
    root = "SPDXRef-Project"

    def related(a: str, kind: str, b: str) -> dict:
        return {"spdxElementId": a, "relationshipType": kind, "relatedSpdxElement": b}

    packages = [{"SPDXID": root, "name": name, "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                 "primaryPackagePurpose": "APPLICATION"}]
    relations = [related("SPDXRef-DOCUMENT", "DESCRIBES", root)]
    relations += [related(root, "DEPENDS_ON", ids[ref]) for ref in sorted(wanted)]
    if gaps:
        relations.append(related(root, "DEPENDS_ON", "NOASSERTION"))
    for ref, c in sorted(found.items()):
        item = {"SPDXID": ids[ref], "name": c.dep.name}
        if _exact_version(c.dep):
            item["versionInfo"] = c.dep.version
        # a Python lockfile names the index, not the file, unless the package comes from a URL or git
        origin = _public_url(c.dep.lock.origin) if c.dep.ecosystem == "npm" or not c.dep.from_registry else ""
        item |= {"downloadLocation": origin or "NOASSERTION", "filesAnalyzed": False}
        if c.own_hashes():
            item["checksums"] = [{"algorithm": alg.upper(), "checksumValue": digest} for alg, digest in c.own_hashes()]
        item["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                 "referenceLocator": ref}]
        comments = [NOT_REGISTRY] if not c.dep.from_registry else []
        if c.file_hashes():
            comments.append(f"the lockfile states a hash for each of {len(c.file_hashes())} files; an SPDX package has "
                            "room for one file, so they are left out")
        if c.left_out():
            comments.append(UNNAMED_HASHES.format(c.left_out()))
        if comments:
            item["comment"] = "; ".join(comments)
        packages.append(item)
        if c.requires is not None:
            relations += [related(ids[ref], "DEPENDS_ON", ids[need]) for need in sorted(c.requires)] or \
                         [related(ids[ref], "DEPENDS_ON", "NONE")]
    creation = {"created": time or "1970-01-01T00:00:00Z", "creators": [f"Tool: slopcheck-{__version__}"]}
    if not time:
        creation["comment"] = "`created` is a placeholder that keeps the output reproducible, not the creation time; " \
                              "set SOURCE_DATE_EPOCH to state one"
    comment = "A package without a DEPENDS_ON relationship has unknown dependencies: its lockfile does not state them."
    if gaps:
        comment = INCOMPLETE + ". " + " | ".join(gaps) + " | " + comment
    doc = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": name,
           "documentNamespace": "", "creationInfo": creation, "comment": comment, "packages": packages,
           "relationships": relations}
    digest = hashlib.sha256(json.dumps(doc).encode()).hexdigest()
    doc["documentNamespace"] = f"https://spdx.org/spdxdocs/slopcheck-{digest}"
    return doc


def export(report, kind: str) -> tuple[str, list[str]]:
    """The document, and why its inventory is not complete (empty when nothing is known to be missing)."""
    found, wanted, gaps = inventory(report)
    build = _cyclonedx if kind == "cyclonedx" else _spdx
    return json.dumps(build(Path(report.root).name or "project", found, wanted, gaps, _source_date()), indent=2), gaps


# --- import -----------------------------------------------------------------------------------------------------

def _check_nesting(doc) -> None:
    level = [doc]
    for _ in range(MAX_NESTING):
        level = [v for x in level for v in (x.values() if isinstance(x, dict) else x) if isinstance(v, (dict, list))]
        if not level:
            return
    raise ValueError("nested too deeply")


def _items(doc: dict, key: str) -> list:
    """doc[key] as a list; a value of another kind would hide every package in it, so that is an error."""
    value = doc.get(key)
    if value is not None and not isinstance(value, list):
        raise ValueError(f"`{key}` is not a list")
    return _list(value)


def _cyclonedx_entries(doc: dict):
    """(package URL, name, version, marked as not from a registry) of every component, nested ones included."""
    stack = [iter(_items(doc, "components"))]
    while stack:
        for c in stack[-1]:
            if isinstance(c, dict):
                if c.get("purl") or c.get("type") != "file":
                    marked = any(isinstance(p, dict) and p.get("name") == NOT_REGISTRY and p.get("value") == "true"
                                 for p in _list(c.get("properties")))
                    yield c.get("purl"), c.get("name"), c.get("version"), marked
                if c.get("components") is not None and not isinstance(c["components"], list):
                    yield None, "components of " + str(c.get("name") or c.get("purl") or "unnamed"), None, False
                stack.append(iter(_list(c.get("components"))))
                break
            yield None, None, None, False
        else:
            stack.pop()


def _spdx_entries(doc: dict):
    described = {i for i in _list(doc.get("documentDescribes")) if isinstance(i, str)}
    described |= {r["relatedSpdxElement"] for r in _list(doc.get("relationships")) if isinstance(r, dict)
                  and r.get("relationshipType") == "DESCRIBES" and isinstance(r.get("relatedSpdxElement"), str)}
    for p in map(_table, _items(doc, "packages")):
        url = next((r.get("referenceLocator") for r in _list(p.get("externalRefs"))
                    if isinstance(r, dict) and r.get("referenceType") == "purl"), None)
        spdx_id = p.get("SPDXID")
        if url or not isinstance(spdx_id, str) or spdx_id not in described:   # the described one is the project
            yield url, p.get("name"), p.get("versionInfo"), str(p.get("comment")).startswith(NOT_REGISTRY)


def parse_sbom(text: str, file: str) -> tuple[list[Dependency], list[str]]:
    """The npm and PyPI packages of a CycloneDX or SPDX 2 JSON document, and why that may not be all of them."""
    doc = _object(text)
    _check_nesting(doc)
    if doc.get("bomFormat") == "CycloneDX":
        entries = _cyclonedx_entries(doc)
        partial = any(str(_table(c).get("aggregate")).startswith("incomplete") for c in _list(doc.get("compositions")))
    elif str(doc.get("spdxVersion")).startswith("SPDX-2."):
        entries = _spdx_entries(doc)
        partial = str(doc.get("comment")).startswith(INCOMPLETE)
    else:
        raise ValueError("not a CycloneDX or SPDX 2 JSON document")
    lines, where = Lines(text), {}
    for m in re.finditer(r'"(pkg:[^"]*)"', text):
        where.setdefault(m.group(1).replace("\\/", "/"), lines.at(m.start()))
    out, unread, elsewhere = {}, [], []
    for url, name, version, marked in entries:
        parsed = parse_purl(url)
        if not parsed:
            unread.append(str(url or name or "unnamed")[:200])
            continue
        ecosystem, real, exact, qualifiers = parsed
        if isinstance(name, str) and canonical(name, ecosystem) == canonical(real, ecosystem):
            real = name                             # the spelling before the package URL normalised it
        host = _host(qualifiers.get("repository_url", ""))
        registry = not marked and "vcs_url" not in qualifiers and \
            _host(qualifiers.get("download_url", "https://pypi.org")) in PUBLIC_REGISTRIES | {"files.pythonhosted.org"}
        dep = Dependency(real, ecosystem, file, where.get(url, 1), registry,
                         version=exact or (version if isinstance(version, str) and version else None),
                         private_registry=host if host and host not in PUBLIC_REGISTRIES else None)
        out.setdefault((ecosystem, real, dep.version, registry, dep.private_registry), dep)
        if not registry:
            elsewhere.append(real[:200])
    notes = ["the document says that its inventory is incomplete"] if partial else []
    if unread:
        notes.append(f"{len(unread)} components without an npm or PyPI package URL were not checked: "
                     f"{some(sorted(set(unread)))}")
    if elsewhere:                                   # git, a path or a URL: no name, registry or OSV.dev check
        notes.append(f"{len(elsewhere)} components not from a registry were not checked: {some(sorted(set(elsewhere)))}")
    return list(out.values()), notes


def _host(url: str) -> str:
    try:
        return urlsplit(url if "://" in url else "//" + url).hostname or ""
    except ValueError:
        return ""
