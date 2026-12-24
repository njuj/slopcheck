"""SBOM export and import, and the files that could not be read.

Every fixture is synthetic. The structural checks below are written from the required fields, value lists and
reference rules of the CycloneDX 1.6 and SPDX 2.3 specifications. They are not the official JSON schemas."""

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from slopcheck import cli, scanner
from slopcheck.lockfiles import parse_package_lock, parse_pnpm_lock, parse_toml_lock, parse_yarn_lock
from slopcheck.model import Dependency, LockEntry
from slopcheck.osv import canonical
from slopcheck.sbom import MAX_NESTING, parse_purl, purl
from slopcheck.scanner import scan


def sha512(seed: str) -> tuple[str, str]:
    """(npm integrity, hex) of synthetic content."""
    digest = hashlib.sha512(seed.encode()).digest()
    return "sha512-" + base64.b64encode(digest).decode(), digest.hex()


SHA256 = hashlib.sha256(b"synthetic wheel").hexdigest()
SHA256_SDIST = hashlib.sha256(b"synthetic sdist").hexdigest()

PACKAGE_LOCK = json.dumps({"name": "app", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "dependencies": {"@babel/core": "^7.0.0", "b": "^2.0.0", "ws-one": "*"},
         "devDependencies": {"alias": "npm:real-name@^1.0.0"}},
    "packages/ws-one": {"version": "0.1.0", "dependencies": {"c": "^1.0.0"}},
    "node_modules/ws-one": {"link": True, "resolved": "packages/ws-one"},
    "node_modules/@babel/core": {"version": "7.0.0", "integrity": sha512("core")[0], "dependencies": {"b": "^1.0.0"},
                                 "resolved": "https://registry.npmjs.org/@babel/core/-/core-7.0.0.tgz",
                                 "optionalDependencies": {"not-installed": "^1.0.0"}},
    "node_modules/@babel/core/node_modules/b": {"version": "1.0.0+build.5"},
    "node_modules/b": {"version": "2.0.0", "integrity": "sha512-not*base64", "peerDependencies": {"c": "*"}},
    "node_modules/c": {"version": "1.0.0", "resolved": "https://user:s3cret@npm.corp.example/npm/c/-/c-1.0.0.tgz?t=s3cret"},
    "node_modules/alias": {"name": "real-name", "version": "1.2.3"},
    "node_modules/fork": {"version": "3.0.0", "resolved": "git+ssh://git:s3cret@git.example/x/fork.git#" + "a" * 40},
}}, indent=2)
UV_LOCK = textwrap.dedent(f'''\
    version = 1
    [[package]]
    name = "app"
    version = "0.1.0"
    source = {{ editable = "." }}
    dependencies = [{{ name = "typing-extensions" }}, {{ name = "zope.interface" }}]

    [[package]]
    name = "Typing_Extensions"
    version = "4.12.2"
    source = {{ registry = "https://pypi.org/simple" }}
    sdist = {{ url = "https://files.pythonhosted.org/packages/te-4.12.2.tar.gz", hash = "sha256:{SHA256_SDIST}", size = 1 }}
    wheels = [{{ url = "https://files.pythonhosted.org/packages/te-4.12.2-py3-none-any.whl", hash = "sha256:{SHA256}" }}]

    [[package]]
    name = "zope.interface"
    version = "6.4"
    source = {{ registry = "https://pypi.corp.example/simple" }}
    wheels = [{{ url = "https://pypi.corp.example/zope.interface-6.4.whl", hash = "sha256:{SHA256}" }}]
    ''')
PIPFILE_LOCK = json.dumps({"default": {"requests": {"version": "==2.19.0", "hashes": ["sha256:" + SHA256, "sha256:" + SHA256_SDIST]},
                                       "fromgit": {"git": "https://git.example/fromgit.git", "ref": "abc"}}})

CORE = "pkg:npm/%40babel/core@7.0.0"
C = "pkg:npm/c@1.0.0?repository_url=https://npm.corp.example"
ZOPE = "pkg:pypi/zope.interface@6.4?repository_url=https://pypi.corp.example"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(a) for a in argv])
    return code, out.getvalue(), err.getvalue()


def identities(deps):
    return {(d.ecosystem, d.name, d.version) for d in deps}


class Project(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name, "shop")
        self.root.mkdir()
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("SOURCE_DATE_EPOCH", None)

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
        return p

    def write_all(self):
        self.write("package-lock.json", PACKAGE_LOCK)
        self.write("api/uv.lock", UV_LOCK)

    def export(self, kind, *more):
        code, out, err = run(self.root, "--sbom", kind, *more)
        self.assertEqual(code, 0, err)
        return json.loads(out), err


class Structure(Project):
    def check_cyclonedx(self, doc):
        self.assertEqual((doc["bomFormat"], doc["specVersion"], doc["version"]), ("CycloneDX", "1.6", 1))
        self.assertLessEqual(set(doc), {"bomFormat", "specVersion", "version", "metadata", "components", "dependencies",
                                        "compositions"})
        subject = doc["metadata"]["component"]
        refs = [c["bom-ref"] for c in doc["components"]] + [subject["bom-ref"]]
        self.assertEqual(len(refs), len(set(refs)))
        lengths = {"MD5": 32, "SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128}
        for c in doc["components"] + [subject] + doc["metadata"]["tools"]["components"]:
            self.assertIn(c["type"], ("application", "library"))
            self.assertTrue(c["name"])
            self.assertLessEqual(set(c), {"type", "bom-ref", "name", "version", "hashes", "purl", "properties",
                                          "externalReferences"})
            for ref in c.get("externalReferences", []):
                self.assertTrue(ref["url"])
                self.assertEqual(ref["type"], "distribution")
            for h in c.get("hashes", []) + [h for r in c.get("externalReferences", []) for h in r["hashes"]]:
                self.assertRegex(h["content"], "^[0-9a-f]{%d}$" % lengths[h["alg"]])
            for p in c.get("properties", []):
                self.assertEqual({type(v) for v in p.values()}, {str})
        nodes = [d["ref"] for d in doc["dependencies"]]
        self.assertEqual(len(nodes), len(set(nodes)))
        for d in doc["dependencies"]:
            self.assertIn(d["ref"], refs)
            self.assertLessEqual(set(d["dependsOn"]), set(refs))
            self.assertEqual(len(d["dependsOn"]), len(set(d["dependsOn"])))
        for c in doc.get("compositions", []):
            self.assertEqual(c["aggregate"], "incomplete")
            self.assertLessEqual(set(c["assemblies"] + c["dependencies"]), set(refs))

    def check_spdx(self, doc):
        for key in ("spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace", "creationInfo"):
            self.assertTrue(doc[key], key)
        self.assertEqual((doc["spdxVersion"], doc["dataLicense"], doc["SPDXID"]), ("SPDX-2.3", "CC0-1.0", "SPDXRef-DOCUMENT"))
        self.assertRegex(doc["documentNamespace"], r"^https://[^#\s]+$")
        self.assertRegex(doc["creationInfo"]["created"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertRegex(doc["creationInfo"]["creators"][0], r"^Tool: \S+-\S+$")
        ids = [p["SPDXID"] for p in doc["packages"]] + [doc["SPDXID"]]
        self.assertEqual(len(ids), len(set(ids)))
        lengths = {"MD5": 32, "SHA1": 40, "SHA256": 64, "SHA384": 96, "SHA512": 128}
        for p in doc["packages"]:
            self.assertRegex(p["SPDXID"], r"^SPDXRef-[A-Za-z0-9.-]+$")
            self.assertTrue(p["name"] and p["downloadLocation"])
            self.assertIs(p["filesAnalyzed"], False)            # otherwise a verification code is required
            for c in p.get("checksums", []):
                self.assertRegex(c["checksumValue"], "^[0-9a-f]{%d}$" % lengths[c["algorithm"]])
            for r in p.get("externalRefs", []):
                self.assertEqual((r["referenceCategory"], r["referenceType"]), ("PACKAGE-MANAGER", "purl"))
        described = 0
        for r in doc["relationships"]:
            self.assertIn(r["relationshipType"], ("DESCRIBES", "DEPENDS_ON"))
            self.assertIn(r["spdxElementId"], ids)
            self.assertIn(r["relatedSpdxElement"], ids + ["NONE", "NOASSERTION"])
            described += r["relationshipType"] == "DESCRIBES"
        self.assertEqual(described, 1)

    def test_required_fields_values_and_references(self):
        self.check_cyclonedx(self.export("cyclonedx")[0])       # an empty project
        self.check_spdx(self.export("spdx")[0])
        self.write_all()
        self.write("old/Pipfile.lock", PIPFILE_LOCK)
        self.write("requirements.txt", "flask\n")
        self.check_cyclonedx(self.export("cyclonedx")[0])
        self.check_spdx(self.export("spdx")[0])


class Content(Project):
    def test_components_hashes_and_relations(self):
        self.write_all()
        doc, err = self.export("cyclonedx")
        self.assertEqual((err, doc.get("compositions"), doc["metadata"].get("properties")), ("", None, None))
        by_ref = {c["bom-ref"]: c for c in doc["components"]}
        self.assertEqual(sorted(by_ref), sorted([
            CORE, "pkg:npm/b@1.0.0%2Bbuild.5", "pkg:npm/b@2.0.0", C, "pkg:npm/real-name@1.2.3",
            "pkg:npm/fork@3.0.0?vcs_url=git%2Bssh://git.example/x/fork.git%40" + "a" * 40,
            "pkg:pypi/app@0.1.0", "pkg:pypi/typing-extensions@4.12.2", ZOPE]))
        self.assertEqual(by_ref[CORE]["hashes"], [{"alg": "SHA-512", "content": sha512("core")[1]}])
        self.assertNotIn("hashes", by_ref["pkg:npm/b@2.0.0"])                  # not base64: not a hash
        self.assertEqual(by_ref[ZOPE]["hashes"], [{"alg": "SHA-256", "content": SHA256}])
        two = by_ref["pkg:pypi/typing-extensions@4.12.2"]                      # a wheel and an sdist: a hash each
        self.assertNotIn("hashes", two)
        self.assertEqual({r["url"].rpartition("/")[2]: r["hashes"][0]["content"] for r in two["externalReferences"]},
                         {"te-4.12.2-py3-none-any.whl": SHA256, "te-4.12.2.tar.gz": SHA256_SDIST})
        graph = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
        self.assertEqual(graph["project"], sorted([CORE, "pkg:npm/b@2.0.0", C, "pkg:npm/real-name@1.2.3",
                                                   "pkg:pypi/app@0.1.0"]))
        self.assertEqual(graph[CORE], ["pkg:npm/b@1.0.0%2Bbuild.5"])           # its own copy, not the one at the top
        self.assertEqual(graph["pkg:npm/b@2.0.0"], [C])
        self.assertEqual(graph[C], [])
        self.assertEqual(graph["pkg:pypi/app@0.1.0"], sorted(["pkg:pypi/typing-extensions@4.12.2", ZOPE]))

    def test_no_credential_or_query_reaches_the_document(self):
        self.write_all()
        for kind in ("cyclonedx", "spdx"):
            self.assertNotIn("s3cret", run(self.root, "--sbom", kind)[1])
        self.assertNotIn("s3cret", run(self.root, "--json", "--offline")[1])

    def test_relations_are_only_what_the_lockfile_states(self):
        self.write("Pipfile.lock", json.dumps({"default": {"requests": {"version": "==2.19.0"}}}))
        doc, _ = self.export("cyclonedx")
        self.assertEqual((len(doc["components"]), doc["dependencies"]), (1, []))
        doc, _ = self.export("spdx")
        self.assertEqual([r["relationshipType"] for r in doc["relationships"]], ["DESCRIBES"])

    def test_hashes_that_name_no_file_are_left_out_and_said_so(self):
        self.write("Pipfile.lock", PIPFILE_LOCK)
        (component,) = self.export("cyclonedx")[0]["components"]
        self.assertNotIn("hashes", component)
        self.assertIn("states 2 hashes", component["properties"][0]["value"])

    def test_same_input_same_bytes_and_a_time_only_when_asked_for(self):
        self.write_all()
        for kind in ("cyclonedx", "spdx"):
            self.assertEqual(run(self.root, "--sbom", kind), run(self.root, "--sbom", kind))
        doc, _ = self.export("cyclonedx")
        self.assertNotIn("serialNumber", doc)
        self.assertNotIn("timestamp", doc["metadata"])
        spdx, _ = self.export("spdx")
        self.assertIn("placeholder", spdx["creationInfo"]["comment"])
        with mock.patch.dict(os.environ, SOURCE_DATE_EPOCH="1700000000"):
            self.assertEqual(self.export("cyclonedx")[0]["metadata"]["timestamp"], "2023-11-14T22:13:20Z")
            timed, _ = self.export("spdx")
        self.assertEqual(timed["creationInfo"]["created"], "2023-11-14T22:13:20Z")
        self.assertNotEqual(timed["documentNamespace"], spdx["documentNamespace"])
        with mock.patch.dict(os.environ, SOURCE_DATE_EPOCH="soon"):
            self.assertEqual(run(self.root, "--sbom", "spdx")[:2], (2, ""))


class Incomplete(Project):
    def reasons(self):
        doc, err = self.export("cyclonedx")
        found = [p["value"] for p in doc["metadata"].get("properties", [])]
        self.assertEqual(bool(found), "compositions" in doc)
        self.assertEqual(err.count("incomplete inventory"), len(found))
        spdx, _ = self.export("spdx")
        self.assertEqual(bool(found), spdx["comment"].startswith("INCOMPLETE INVENTORY"))
        self.assertEqual(bool(found), any(r["relatedSpdxElement"] == "NOASSERTION" for r in spdx["relationships"]))
        return found

    def test_each_known_gap_is_marked(self):
        lock = '{"packages": {"node_modules/lodash": {"version": "4.17.15"}}}'
        self.write("package.json", '{"dependencies": {"lodash": "^4.0.0"}}')
        self.write("package-lock.json", lock)
        self.assertEqual(self.reasons(), [])
        self.write("api/requirements.txt", "flask==3.0.0\n")
        self.write("web/package.json", "{")
        self.write("web/yarn.lock", '"odd entry":\n  resolved "x"\n')
        self.write("old/Pipfile.lock", PIPFILE_LOCK)
        (self.root / "bundle.js").write_text("x" * 1_100_000)               # not read, but holds no dependency
        got = self.reasons()
        self.assertEqual([g.split(": ")[0] for g in got],
                         ["api/requirements.txt", "old/Pipfile.lock", "web/package.json", "web/yarn.lock"])
        self.assertIn("flask", got[0])
        self.assertIn("fromgit", got[1])

    def test_a_lockfile_of_another_folder_does_not_cover_a_manifest(self):
        self.write("a/package-lock.json", '{"packages": {"node_modules/lodash": {"version": "4.17.15"}}}')
        self.write("b/package.json", '{"dependencies": {"lodash": "^4.0.0"}}')
        self.assertEqual(len(self.reasons()), 1)


def refuse(*names):
    """open() fails with "Permission denied" for files of these names, as for one another program holds locked."""
    real = scanner._read_bytes

    def read(path, limit):
        if path.name in names:
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, limit)
    return mock.patch.object(scanner, "_read_bytes", read)


class Unreadable(Project):
    def test_an_unreadable_dependency_file_is_listed_as_skipped(self):
        """N19: it was only a "could not parse" finding, while an unreadable app.js was in `skipped`."""
        for name in ("package.json", "package-lock.json", "app.js", ".npmrc"):
            with self.subTest(name=name):
                path = self.write(name, "{}")
                with refuse(name):
                    report = scan(self.root, online=False)
                self.assertEqual(report.skipped, [(name, "could not read: Permission denied")])
                self.assertFalse(report.complete)
                self.assertNotIn(str(self.root), str([f.detail for f in report.findings]))
                path.unlink()

    def test_a_folder_that_cannot_be_listed_is_skipped_not_forgotten(self):
        self.write("web/package.json", '{"dependencies": {"lodash": "^4.0.0"}}')
        real = os.scandir

        def scandir(path):
            if Path(path).name == "web":
                raise PermissionError(13, "Permission denied", str(path))
            return real(path)
        with mock.patch("os.scandir", scandir):
            report = scan(self.root, online=False)
            self.assertEqual(report.skipped, [("web", "could not read: Permission denied")])

    def test_the_sbom_says_so(self):
        self.write("package.json", "{}")
        with refuse("package.json"):
            doc, _ = self.export("cyclonedx")
        self.assertEqual([p["value"] for p in doc["metadata"]["properties"]],
                         ["package.json: could not read: Permission denied"])


class Import(Project):
    def sbom(self, doc, name="bom.json"):
        return self.write(name, doc if isinstance(doc, str) else json.dumps(doc))

    def test_round_trip(self):
        self.write_all()
        self.write("old/Pipfile.lock", PIPFILE_LOCK)
        before = identities(scan(self.root, online=False).locked)
        self.assertEqual(len(before), 10)
        for kind in ("cyclonedx", "spdx"):
            text = run(self.root, "--sbom", kind)[1]
            for encoding in ("utf-8", "utf-16", "utf-8-sig"):                  # PowerShell's `>` adds a mark
                with self.subTest(kind=kind, encoding=encoding):
                    file = self.root.parent / "out.json"
                    file.write_bytes(text.encode(encoding))
                    report = scan(file, online=False)
                    self.assertEqual(identities(report.dependencies), before)
                    self.assertEqual({d.name for d in report.dependencies if not d.from_registry}, {"app", "fork"})
                    self.assertEqual({d.name: d.private_registry for d in report.dependencies if d.private_registry},
                                     {"c": "npm.corp.example", "zope.interface": "pypi.corp.example"})
                    self.assertEqual((report.skipped, report.complete),    # Pipfile.lock has a git entry
                                     ([("out.json", "the document says that its inventory is incomplete"),
                                       ("out.json", "2 components not from a registry were not checked: app, fork")],
                                      False))

    def test_components_get_the_name_and_osv_checks(self):
        path = self.sbom({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
            {"type": "library", "name": "outer", "purl": "pkg:npm/lodash@4.17.15", "components": [
                {"type": "library", "name": "reqeusts", "purl": "pkg:pypi/reqeusts@0.0.1"}]},
            {"type": "library", "group": "@babel", "name": "core", "version": "7.0.0", "purl": "pkg:npm/@babel/core"},
            {"type": "library", "name": "gin", "purl": "pkg:golang/github.com/gin-gonic/gin@v1.9.0"},
            {"type": "library", "name": "no-purl", "version": "1"}, {"type": "file", "name": "/bin/sh"}]})
        code, out, _ = run(path, "--offline", "--json", "--fail-on", "medium")
        doc = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual([(d["name"], d["version"]) for d in doc["dependencies"]],
                         [("lodash", "4.17.15"), ("reqeusts", "0.0.1"), ("@babel/core", "7.0.0")])
        self.assertEqual([(f["subject"], f["title"]) for f in doc["findings"]], [("reqeusts", "looks like 'requests'")])
        self.assertEqual((doc["schema_version"], doc["complete"], len(doc["skipped"])), (2, False, 1))
        self.assertIn("2 components", doc["skipped"][0]["reason"])
        client = mock.Mock(query=mock.Mock(return_value={("npm", "lodash", "4.17.15"): ["MAL-1"]}),
                           details=mock.Mock(return_value={"MAL-1": {"id": "MAL-1"}}))
        report = scan(path, registry=mock.Mock(lookup_all=mock.Mock(return_value={})), osv_client=client)
        self.assertIn(("lodash", "known malicious package"), [(f.subject, f.title) for f in report.findings])

    def test_spdx_from_another_tool(self):
        path = self.sbom({"spdxVersion": "SPDX-2.2", "documentDescribes": ["SPDXRef-app"], "packages": [
            {"SPDXID": "SPDXRef-app", "name": "app"},
            {"SPDXID": "SPDXRef-1", "name": "Django", "versionInfo": "3.2.0", "externalRefs": [
                {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a"},
                {"referenceCategory": "PACKAGE_MANAGER", "referenceType": "purl", "referenceLocator": "pkg:pypi/django@3.2.0"}]}]})
        report = scan(path, online=False)
        self.assertEqual((identities(report.dependencies), report.skipped), ({("pypi", "Django", "3.2.0")}, []))

    def test_a_file_that_is_not_an_sbom_is_an_error(self):
        nested = '{"bomFormat": "CycloneDX", "x": ' + "[" * (MAX_NESTING + 1) + "]" * (MAX_NESTING + 1) + "}"
        for text, why in (("{", "Expecting"), ("[]", "not a JSON object"), ('{"packages": {}}', "not a CycloneDX"),
                          ('{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}', "not a CycloneDX"),
                          (nested, "nested too deeply"), ("[" * 200_000, ""),
                          ('{"bomFormat": "CycloneDX", "components": {"component": [{"purl": "pkg:npm/a@1"}]}}',
                           "`components` is not a list"),
                          ('{"spdxVersion": "SPDX-2.3", "packages": {"a": 1}}', "`packages` is not a list")):
            with self.subTest(text=text[:40]):
                code, out, err = run(self.sbom(text), "--offline")
                self.assertEqual((code, out), (2, ""))
                self.assertIn(why, err)

    def test_wrong_shapes_do_not_crash(self):
        odd = [5, None, [], {}, "x", {"purl": 5}, {"purl": []}, {"purl": "pkg:"}, {"purl": "pkg:npm/"}, {"purl": "pkg:npm/%ff@1"},
               {"purl": "pkg:npm/a@1?repository_url=//["}, {"purl": "pkg:npm/a@2?" + "a=1&" * 99}, {"name": [], "components": 5},
               {"purl": "pkg:pypi/x@1", "name": "\ud800", "properties": [5, {"name": []}]}]
        for doc in ({"bomFormat": "CycloneDX", "components": odd},
                    {"spdxVersion": "SPDX-2.3", "relationships": [5, {"relationshipType": "DESCRIBES", "relatedSpdxElement": []}],
                     "documentDescribes": [[]], "packages": [5, {"SPDXID": "a", "externalRefs": [5, *odd]},
                                  {"externalRefs": [{"referenceType": "purl", "referenceLocator": p.get("purl")}
                                                    for p in odd if isinstance(p, dict)]}]}):
            self.assertFalse([f for f in scan(self.sbom(doc), online=False).findings if f.rule == "parse-error"])

    def test_nothing_is_left_out_without_saying_so(self):
        """Review: these three were checked by nothing, and the report said complete, exit 0."""
        path = self.sbom({"bomFormat": "CycloneDX", "components": [
            {"type": "library", "name": "event-stream", "purl": "pkg:npm/event-stream@3.3.6",
             "properties": [{"name": "slopcheck:not-from-a-registry", "value": "false"}]},
            {"type": "library", "name": "flatmap-stream", "purl": "pkg:npm/flatmap-stream@0.1.1?vcs_url=git+https://github.com/a/b"},
            {"type": "library", "name": "x", "purl": "pkg:npm/x@1.0?download_url=https://evil.example/x.tgz"},
            {"type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.3.0"},
            {"type": "library", "name": "outer", "components": {"component": []}}]})
        client = mock.Mock(query=mock.Mock(return_value={}), details=mock.Mock(return_value={}))
        report = scan(path, registry=mock.Mock(lookup_all=mock.Mock(return_value={})), osv_client=client)
        self.assertEqual({d.name for d in client.query.call_args[0][0]}, {"event-stream", "left-pad"})
        self.assertEqual(report.skipped, [
            ("bom.json", "2 components without an npm or PyPI package URL were not checked: components of outer, outer"),
            ("bom.json", "2 components not from a registry were not checked: flatmap-stream, x")])
        self.assertFalse(report.complete)

    def test_an_spdx_id_of_the_wrong_kind_is_reported_not_a_crash(self):
        path = self.sbom({"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-app"],
                          "packages": [{"SPDXID": ["x"], "name": "a"}, {"SPDXID": {"y": 1}}]})
        report = scan(path, online=False)
        self.assertEqual(report.skipped, [("bom.json", "2 components without an npm or PyPI package URL were not "
                                                       "checked: a, unnamed")])
        self.assertFalse([f for f in report.findings if f.rule == "parse-error"])

    def test_a_token_in_an_index_path_does_not_reach_the_document(self):
        self.write("poetry.lock", textwrap.dedent('''\
            [[package]]
            name = "p"
            version = "1.0"
            [package.source]
            type = "legacy"
            url = "https://pypi.fury.io/S3CRETTOKEN/acme/"
            '''))
        self.write("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"node_modules/q": {
            "version": "1.0.0", "resolved": "https://npm.fury.io/S3CRETTOKEN/acme/q/-/q-1.0.0.tgz"}}}))
        doc, _ = self.export("cyclonedx")
        self.assertEqual(sorted(c["purl"] for c in doc["components"]),
                         ["pkg:npm/q@1.0.0?repository_url=https://npm.fury.io",
                          "pkg:pypi/p@1.0?repository_url=https://pypi.fury.io"])

    def test_a_negative_source_date_epoch_is_an_error(self):
        self.write_all()
        with mock.patch.dict(os.environ, SOURCE_DATE_EPOCH="-1"):
            code, out, err = run(self.root, "--sbom", "cyclonedx")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("SOURCE_DATE_EPOCH is not a time in seconds: -1", err)

    def test_an_sbom_inside_a_project_is_not_read(self):
        """`slopcheck . --sbom cyclonedx > bom.json` creates an empty bom.json before the scan starts."""
        self.write("bom.json", "")
        self.assertEqual(self.export("cyclonedx")[1], "")

    def test_export_needs_a_directory(self):
        code, out, err = run(self.sbom({"bomFormat": "CycloneDX"}), "--sbom", "spdx")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("needs a project directory", err)


class PackageUrl(unittest.TestCase):
    def test_encoding_and_parsing(self):
        cases = {("npm", "@angular/animation", "12.3.1"): "pkg:npm/%40angular/animation@12.3.1",
                 ("npm", "JSONStream", "1.3.5"): "pkg:npm/JSONStream@1.3.5",
                 ("pypi", "Typing_Extensions", "1!4.0+local.1"): "pkg:pypi/typing-extensions@1%214.0%2Blocal.1",
                 ("npm", "a b?#%@x", "1.0.0"): "pkg:npm/a%20b%3F%23%25%40x@1.0.0",
                 ("npm", "\ud800", "1.0.0"): "pkg:npm/%ED%A0%80@1.0.0"}
        for (ecosystem, name, version), url in cases.items():
            with self.subTest(url=url):
                self.assertEqual(purl(Dependency(name, ecosystem, "x", 1, version=version)), url)
                if name != "\ud800":
                    parsed = parse_purl(url)
                    self.assertEqual((canonical(parsed[1], ecosystem), parsed[2]), (canonical(name, ecosystem), version))

    def test_a_url_where_the_version_goes_is_not_a_version(self):
        d = Dependency("x", "npm", "f", 1, False, version="git+https://tok:s3cret@git.example/x.git#abcdef1",
                       lock=LockEntry("git+https://tok:s3cret@git.example/x.git#abcdef1"))
        self.assertEqual(purl(d), "pkg:npm/x?vcs_url=git%2Bhttps://git.example/x.git%40abcdef1")


class LockfileRelations(unittest.TestCase):
    def relations(self, deps):
        return {(d.name, d.version): d.lock.requires and set(d.lock.requires) for d in deps}

    def test_package_lock_v1(self):
        text = json.dumps({"lockfileVersion": 1, "requires": True, "dependencies": {
            "a": {"version": "1.0.0", "requires": {"b": "^1.0.0", "c": "^1.0.0"},
                  "dependencies": {"b": {"version": "1.0.0", "requires": {"c": "*"}}}},
            "b": {"version": "2.0.0"}, "c": {"version": "npm:real-c@1.5.0"}}})
        self.assertEqual(self.relations(parse_package_lock(text, "x")), {
            ("a", "1.0.0"): {("b", "1.0.0"), ("real-c", "1.5.0")}, ("b", "1.0.0"): {("real-c", "1.5.0")},
            ("b", "2.0.0"): (), ("real-c", "1.5.0"): ()})
        old = '{"dependencies": {"a": {"version": "1.0.0"}}}'       # npm 5.0 wrote no `requires`: not stated
        self.assertEqual(self.relations(parse_package_lock(old, "x")), {("a", "1.0.0"): None})

    def test_yarn(self):
        integrity, digest = sha512("a")
        classic = textwrap.dedent(f'''\
            # yarn lockfile v1


            "@s/a@^1.0.0", "@s/a@^1.1.0":
              version "1.1.0"
              resolved "https://registry.yarnpkg.com/@s/a/-/a-1.1.0.tgz#0123"
              integrity {integrity}
              dependencies:
                b "^2.0.0"
                other "npm:real@^3.0.0"

            b@^2.0.0:
              version "2.0.1"
              dependencies:
                gone "^9.0.0"

            "other@npm:real@^3.0.0":
              version "3.0.0"
            ''')
        gaps = []
        deps = parse_yarn_lock(classic, "yarn.lock", gaps)
        self.assertEqual(self.relations(deps), {("@s/a", "1.1.0"): {("b", "2.0.1"), ("real", "3.0.0")},
                                                ("b", "2.0.1"): None, ("real", "3.0.0"): ()})
        self.assertEqual((deps[0].lock.files, gaps), ((("", "sha512", digest),), []))
        berry = textwrap.dedent('''\
            __metadata:
              version: 8

            "a@npm:^1.0.0":
              version: 1.0.0
              resolution: "a@npm:1.0.0"
              dependencies:
                b: "npm:^2.0.0"
              checksum: 10c0/abcdef
              languageName: node

            "b@npm:^2.0.0":
              version: 2.0.0
            ''')
        deps = parse_yarn_lock(berry, "yarn.lock", gaps)
        self.assertEqual(self.relations(deps), {("a", "1.0.0"): {("b", "2.0.0")}, ("b", "2.0.0"): ()})
        self.assertEqual((deps[0].lock.files, gaps), ((), []))         # the checksum is of yarn's own zip

    def test_pnpm(self):
        integrity, digest = sha512("a")
        v9 = textwrap.dedent(f'''\
            lockfileVersion: '9.0'

            packages:

              '@s/a@1.0.0':
                resolution: {{integrity: {integrity}}}
                engines: {{node: '>=18'}}

              b@2.0.0:
                resolution: {{integrity: {integrity}}}

              c@https://codeload.git.example/c/tar.gz/abc:
                resolution: {{tarball: https://codeload.git.example/c/tar.gz/abc}}

            snapshots:

              '@s/a@1.0.0(b@2.0.0)':
                dependencies:
                  b: 2.0.0
                  ws: link:../ws

              b@2.0.0:
                dependencies:
                  c: https://codeload.git.example/c/tar.gz/abc
            ''')
        gaps = []
        deps = parse_pnpm_lock(v9, "pnpm-lock.yaml", gaps)
        self.assertEqual(self.relations(deps), {("@s/a", "1.0.0"): {("b", "2.0.0")}, ("b", "2.0.0"): None})
        self.assertEqual(deps[0].lock.files, (("", "sha512", digest),))
        self.assertEqual(len(gaps), 1)
        v5 = textwrap.dedent('''\
            lockfileVersion: 5.4

            packages:

              /a/1.0.0_b@2.0.0:
                resolution: {integrity: sha512-x}
                dependencies:
                  b: 2.0.0
                  alias: /real/3.0.0
                dev: false

              /b/2.0.0:
                resolution: {integrity: sha512-y}

              /real/3.0.0:
                resolution: {integrity: sha512-z}
            ''')
        self.assertEqual(self.relations(parse_pnpm_lock(v5, "pnpm-lock.yaml")), {
            ("a", "1.0.0"): {("b", "2.0.0"), ("real", "3.0.0")}, ("b", "2.0.0"): (), ("real", "3.0.0"): ()})

    def test_poetry(self):
        entry = '[[package]]\nname = "{}"\nversion = "{}"\nfiles = [{{file = "{}.whl", hash = "sha256:' + SHA256 + '"}}]\n\n'
        text = (entry.format("a", "1.0", "a") + '[package.dependencies]\nB_c = ">=1"\nnot-locked = "*"\n\n' +
                entry.format("b-c", "1.0", "bc") + '[package.dependencies]\nd = "*"\n\n' +
                entry.format("d", "1.0", "d") + entry.format("d", "2.0", "d"))
        deps = parse_toml_lock(text, "poetry.lock")
        self.assertEqual(self.relations(deps), {("a", "1.0"): {("B_c", "1.0")}, ("b-c", "1.0"): None,   # which d?
                                                ("d", "1.0"): (), ("d", "2.0"): ()})
        self.assertEqual(deps[0].lock.files, (("a.whl", "sha256", SHA256),))

    def test_relations_of_a_hostile_lockfile_take_bounded_time(self):
        import time
        deep = "node_modules/a/" * 20_000 + "node_modules/b"
        packages = {deep: {"version": "1.0.0", "dependencies": {f"p{i}": "*" for i in range(20_000)}},
                    "w/" * 100_000: {"dependencies": {f"p{i}": "*" for i in range(20_000)}}}
        started = time.perf_counter()
        (dep,) = parse_package_lock(json.dumps({"packages": packages}), "x")
        self.assertLess(time.perf_counter() - started, 5)
        self.assertIsNone(dep.lock.requires)


if __name__ == "__main__":
    unittest.main()
