"""Hostile input: malformed and oversized files, pathological lines, links, broken or odd network answers,
terminal escapes. Every test here fails on 0.2.0 (hangs, crashes, or gives a wrong verdict) unless its docstring
says it is a guard."""

import io
import json
import os
import subprocess
import tempfile
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from slopcheck import cli, osv, registry, scanner
from slopcheck.deps import assess
from slopcheck.lockfiles import parse_package_lock, parse_yarn_lock
from slopcheck.model import Dependency, Finding, PackageInfo
from slopcheck.rules import mask, scan_line
from slopcheck.scanner import Report, scan

# Secret-shaped strings are assembled at runtime so this repository never contains a literal token.
GH_TOKEN = "gh" + "p_" + "a1B2c3D4" * 4 + "e5F6"
AWS_KEY = "AK" + "IA" + "Q3EGXZ7KLMN4P2RT"


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


def serve(routes):
    """urlopen stand-in: `routes` maps a URL suffix to a JSON-able document, raw bytes, or an HTTP status."""
    def urlopen(req, timeout=None):
        for suffix, body in routes.items():
            if req.full_url.endswith(suffix):
                if isinstance(body, int):
                    raise urllib.error.HTTPError(req.full_url, body, "error", {}, None)
                return Answer(body if isinstance(body, bytes) else json.dumps(body).encode())
        raise urllib.error.HTTPError(req.full_url, 404, "not found", {}, None)
    return mock.patch("urllib.request.urlopen", urlopen)


def offline_stubs():
    return (mock.Mock(lookup_all=mock.Mock(return_value={})),
            mock.Mock(query=mock.Mock(return_value={}), details=mock.Mock(return_value={})))


class Project(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p


class ParserTest(Project):
    def test_yarn_entry_without_version_takes_linear_time(self):
        text = "a@^1.0.0:\n" + "    resolved x\n" * 40 + "b@^2.0.0:\n  version \"2.0.0\"\n"
        started = time.perf_counter()
        deps = parse_yarn_lock(text, "yarn.lock")
        self.assertLess(time.perf_counter() - started, 2)
        self.assertEqual([(d.name, d.version) for d in deps], [("b", "2.0.0")])

    def test_line_lookup_does_not_rescan_the_file_per_package(self):
        # 5 MB: 0.1 s here, 68 s when every package counted the newlines from the top of the file
        packages = {f"node_modules/pkg{i}": {"version": "1.0.0", "integrity": "sha512-" + "A" * 86,
                                             "resolved": f"https://registry.npmjs.org/pkg{i}/-/pkg{i}-1.0.0.tgz"}
                    for i in range(20000)}
        text = json.dumps({"lockfileVersion": 3, "packages": packages}, indent=2)
        started = time.perf_counter()
        deps = parse_package_lock(text, "package-lock.json")
        self.assertLess(time.perf_counter() - started, 10)
        self.assertEqual(deps[-1].line, text.splitlines().index('    "node_modules/pkg19999": {') + 1)

    def test_wrong_shapes_are_reported_not_crashes(self):
        cases = {
            "package-lock.json": ['[1, 2]', '{"packages": {"node_modules/a": {"version": "1.0.0", "name": 5}}}'],
            "Pipfile.lock": ['[]', '{"default": {"a": "==1.0"}}'],
            "poetry.lock": ['package = {name = "a"}', '[[package]]\nname = 5\nversion = "1"\n'],
            "package.json": ['[]', '{"dependencies": ["a"]}'],
            "pyproject.toml": ['[project]\noptional-dependencies = ["a"]\n', '[project]\ndependencies = [5]\n',
                               '[tool.poetry]\ndependencies = ["a"]\n'],
            "nb.ipynb": ['{"cells": ["x", {"source": [1, "eval(input())"]}]}'],
        }
        for name, texts in cases.items():
            for text in texts:
                with self.subTest(name=name, text=text):
                    self.write(name, text)
                    report = scan(self.root, online=True, registry=offline_stubs()[0], osv_client=offline_stubs()[1])
                    self.assertTrue(all(f.title.startswith("could not parse") for f in report.findings),
                                    [f.title for f in report.findings])
                    (self.root / name).unlink()

    def test_deep_nesting_is_read_or_reported(self):
        def lockfile(depth):
            return ('{"lockfileVersion": 1, "dependencies": ' +
                    "".join('{"p%d": {"version": "1.0.0", "dependencies": ' % i for i in range(depth)) +
                    "{}" + "}}" * depth + "}")
        # as deep as this Python's json reads, up to 1,200 levels (a recursive walk of 1,200 ran out of stack)
        depth = next(d for d in range(1200, 0, -100) if self._parses(lockfile(d)))
        self.assertEqual(len(parse_package_lock(lockfile(depth), "package-lock.json")), depth)
        self.write("pyproject.toml", "[project]\ndependencies = " + "[" * 5000 + "]" * 5000 + "\n")
        report = scan(self.root, online=False)
        self.assertEqual([(f.title, f.detail) for f in report.findings],
                         [("could not parse manifest", "nested too deeply")])

    def test_lockfile_with_windows_line_endings(self):
        """Guard: the bounded read must keep read_text()'s newline translation."""
        (self.root / "yarn.lock").write_bytes(b'lodash@^4.17.0:\r\n  version "4.17.15"\r\n')
        self.assertEqual([(d.name, d.version, d.line) for d in scan(self.root, online=False).locked],
                         [("lodash", "4.17.15", 1)])

    @staticmethod
    def _parses(text):
        try:
            json.loads(text)
            return True
        except RecursionError:
            return False

    def test_oversized_lockfile_is_reported_not_read(self):
        self.write("package-lock.json", '{"packages": {}, "pad": "' + "x" * 1_100_000 + '"}')
        with mock.patch.object(scanner, "MAX_DEPENDENCY_FILE_BYTES", 1_000_000):
            report = scan(self.root, online=False)
        self.assertEqual([(f.title, f.detail) for f in report.findings],
                         [("could not parse lockfile", "larger than 1 MB")])
        self.assertFalse(report.complete)


class RuleCostTest(unittest.TestCase):
    def test_every_rule_is_linear_on_a_long_line(self):
        prefixes = {".py": [".run(", "subprocess.x(", "yaml.load(", "password='", ".execute('", "SECRET_KEY='",
                            "allow_origins=[", " "],
                    ".js": ["algorithms:[", "exec(`", ".innerHTML=x", "localStorage.setItem('", "cors(", " "]}
        for suffix, starts in prefixes.items():
            for start in starts:
                line = start * (200_000 // len(start))
                with self.subTest(start=start):
                    started = time.perf_counter()
                    scan_line(line, suffix)
                    self.assertLess(time.perf_counter() - started, 5)


class SecretOutputTest(Project):
    def test_secret_values_are_masked_inside_code_snippets(self):
        key = "dj" + "ango-insecure-" + "q8v0eb3kw" * 3
        self.write("settings.py", f'SECRET_KEY = "{key}"\nrequests.get(u, verify=False, auth="{GH_TOKEN}")\n')
        report = scan(self.root, online=False)
        text = cli.render(report, 0.1, False, cli.ASCII) + json.dumps([f.__dict__ for f in report.findings])
        self.assertEqual(sorted(f.title for f in report.findings),
                         ["GitHub token", "TLS verification turned off", "hard-coded framework secret key"])
        self.assertNotIn(key[4:], text)
        self.assertNotIn(GH_TOKEN[4:], text)

    def test_short_secrets_show_no_characters(self):
        self.assertEqual(mask("Tr0ub4dor&3x"), "********")
        hits = scan_line('password = "Tr0ub4dor&3x"', ".py")
        self.assertEqual(hits[0][1], "********")
        self.assertEqual(mask(GH_TOKEN), "ghp_…****")


class WalkTest(Project):
    def link_dir(self, link, target):
        if os.name == "nt":  # a junction needs no privilege; a symlink does
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
        else:
            os.symlink(target, link)

    def test_directory_link_loop_is_not_followed(self):
        self.write("app.py", "DEBUG = True\n")
        (self.root / "sub").mkdir()
        self.link_dir(self.root / "sub" / "loop", self.root)
        report = scan(self.root, online=False)
        self.assertEqual([f.file for f in report.findings], ["app.py"])
        self.assertEqual(report.skipped, [("sub/loop", "link, not followed")])

    def test_file_link_out_of_the_project_is_not_read(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        creds = Path(outside.name, "credentials")
        creds.write_text(f"aws_access_key_id = {AWS_KEY}\n")
        try:
            os.symlink(creds, self.root / "config.ini")
        except OSError:
            self.skipTest("creating symlinks needs a privilege here")
        report = scan(self.root, online=False)
        self.assertEqual((report.findings, report.skipped), ([], [("config.ini", "link, not followed")]))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFOs on this platform")
    def test_fifo_is_not_opened(self):
        os.mkfifo(self.root / "pipe.py")
        report = scan(self.root, online=False)
        self.assertEqual(report.skipped, [("pipe.py", "not a regular file")])


class RegistryAnswerTest(unittest.TestCase):
    PYPI = "/pypi/internal-tool/json"
    NPM = "registry.npmjs.org/internal-tool"

    def lookup(self, dep, routes):
        with serve(routes):
            return registry.Registry().lookup(dep)

    def test_unexpected_answers_are_unverified_not_missing(self):
        py = Dependency("internal-tool", "pypi", "requirements.txt", 1)
        js = Dependency("internal-tool", "npm", "package.json", 1)
        cases = [(py, {self.PYPI: {"info": {"name": "internal-tool"}}}),        # no "releases": not an answer
                 (py, {self.PYPI: {"info": {}, "releases": []}}),
                 (py, {self.PYPI: {"releases": {"1.0": [{"upload_time_iso_8601": 5}]}}}),
                 (py, {self.PYPI: b"[" * 100_000 + b"]" * 100_000}),
                 (js, {self.NPM: {"name": "internal-tool"}}),
                 (js, {self.NPM: {"versions": ["1.0.0"]}})]
        for dep, routes in cases:
            with self.subTest(routes=str(routes)[:80]):
                info = self.lookup(dep, routes)
                self.assertTrue(info.error)
                registry_name = "PyPI" if dep.ecosystem == "pypi" else "npm"
                self.assertEqual([f.title for f in assess(dep, info)], [f"could not verify on {registry_name}"])

    def test_odd_download_count_is_ignored(self):
        dep = Dependency("internal-tool", "npm", "package.json", 1)
        doc = {"versions": {f"1.{i}.0": {} for i in range(30)}, "time": {"created": "2015-01-01T00:00:00Z"}}
        info = self.lookup(dep, {self.NPM: doc, "last-week/internal-tool": {"downloads": "lots"}})
        self.assertEqual((info.error, info.weekly_downloads), (None, None))
        assess(dep, info)

    def test_unpublished_package_is_missing(self):
        """Guard: the shape checks above must not turn a real unpublish record into "could not verify"."""
        dep = Dependency("internal-tool", "npm", "package.json", 1)
        info = self.lookup(dep, {self.NPM: {"name": "internal-tool", "time": {"unpublished": {"time": "2020-01-01"}}}})
        self.assertEqual((info.exists, info.error), (False, None))

    def test_answer_size_is_bounded(self):
        class Endless(Answer):
            def read(self, n=-1):
                return b"x" * (1 << 20 if n is None or n < 0 else n)
        with mock.patch.object(registry, "MAX_ANSWER_BYTES", 5_000_000), \
                mock.patch("urllib.request.urlopen", lambda req, timeout=None: Endless()):
            info = registry.Registry().lookup(Dependency("x", "pypi", "requirements.txt", 1))
        self.assertEqual(info.error, "answer larger than 5 MB")


class OSVAnswerTest(unittest.TestCase):
    DEPS = [Dependency("lodash", "npm", "package-lock.json", 3, version="4.17.15", direct=False),
            Dependency("left-pad", "npm", "package-lock.json", 9, version="1.3.0", direct=False)]

    def check(self, routes, deps=DEPS):
        with serve(routes):
            return [(f.severity, f.title) for f in osv.check(deps)]

    def test_answer_that_does_not_cover_every_package_is_not_clean(self):
        for batch in ({"results": []}, {"results": [{}]}, {"results": None}, {"results": {"a": 1}},
                      {"results": [{"vulns": ["GHSA-x"]}, {}]}, b"[" * 100_000 + b"]" * 100_000):
            with self.subTest(batch=str(batch)[:60]):
                self.assertEqual(self.check({"querybatch": batch}),
                                 [("low", "could not check OSV.dev for known malware and vulnerabilities")])

    def test_one_unreadable_advisory_does_not_hide_the_others(self):
        dep = Dependency("crossenv", "npm", "package.json", 1, version="1.0.0")
        got = self.check({"querybatch": {"results": [{"vulns": [{"id": "MAL-2025-1"}, {"id": "GHSA-gone"}]}]},
                          "/vulns/MAL-2025-1": {"id": "MAL-2025-1", "summary": "Malicious code in crossenv"},
                          "/vulns/GHSA-gone": 404}, [dep])
        self.assertEqual(got, [("critical", "known malicious package"),
                               ("low", "could not read 1 advisory from OSV.dev")])

    def test_unread_advisory_still_counts_but_claims_no_fix(self):
        dep = Dependency("lodash", "npm", "package-lock.json", 3, version="4.17.15")
        with serve({"querybatch": {"results": [{"vulns": [{"id": "GHSA-gone"}]}]}, "/vulns/GHSA-gone": 503}):
            vuln, note = osv.check([dep])
        self.assertEqual(vuln.title, "1 known vulnerability in 4.17.15")
        self.assertIn("could not be read", vuln.fix)
        self.assertEqual(note.rule, "osv-unavailable")


class TerminalOutputTest(unittest.TestCase):
    def test_controls_and_bidi_marks_are_escaped(self):
        hostile = "a\x1b]0;owned\x07b\u202ec\nd\x9be"
        def report(extra):
            r = Report(root="x", findings=[Finding("high", "code", "t" + extra, "f" + extra, 1, "d" + extra,
                                                   "x" + extra, "s" + extra)])
            r.skipped = [("g" + extra, "link, not followed")]
            return cli.render(r, 0.1, False, cli.UNICODE)
        text = report(hostile)
        self.assertFalse(set(text) & set("\x1b\x07\u202e\x9b"))
        self.assertIn("a\\x1b]0;owned\\x07b\\u202ec\\nd\\x9be", text)
        self.assertEqual(text.count("\n"), report("").count("\n"))


class EvidenceTest(Project):
    def test_lookalike_says_how_the_name_differs(self):
        cases = {"reqeusts": "two neighbouring letters swapped", "requestss": "one letter added",
                 "reqests": "one letter missing", "python-openai": "the decorative prefix `python-`"}
        for name, how in cases.items():
            with self.subTest(name=name):
                (f,) = assess(Dependency(name, "pypi", "requirements.txt", 1), None)
                self.assertIn(how, f.detail)
                self.assertEqual((f.rule, f.confidence, f.evidence[:1]), ("lookalike", "heuristic", f.detail[:1]))

    def test_every_finding_carries_rule_confidence_and_evidence(self):
        self.write("requirements.txt", "reqeusts\nsklearn\n")
        self.write("app.py", f'requests.get(u, verify=False)\ntoken = "{GH_TOKEN}"\n')
        self.write(".env", "DEBUG=1\n")
        self.write("package-lock.json", '{"packages": {"node_modules/crossenv": {"version": "1.0.0"}}}')
        fake = mock.Mock(query=mock.Mock(return_value={("npm", "crossenv", "1.0.0"): ["MAL-2025-1"]}),
                         details=mock.Mock(return_value={"MAL-2025-1": {"id": "MAL-2025-1"}}))
        reg = mock.Mock(lookup_all=mock.Mock(return_value={("pypi", "reqeusts"): PackageInfo(False, evidence="404")}))
        report = scan(self.root, online=True, registry=reg, osv_client=fake)
        self.assertEqual(len(report.findings), 6)
        for f in report.findings:
            with self.subTest(title=f.title):
                self.assertIn(f.confidence, ("confirmed", "strong", "heuristic"))
                self.assertTrue(f.rule and f.evidence)
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch.object(scanner, "Registry", return_value=reg), \
                mock.patch.object(osv, "OSV", return_value=fake):
            cli.main([str(self.root), "--json"])
        doc = json.loads(out.getvalue())
        self.assertEqual((doc["schema_version"], doc["complete"], doc["skipped"]), (2, True, []))


class PrivateRegistryTest(Project):
    def scan_missing(self):
        missing = PackageInfo(False)
        reg = mock.Mock(lookup_all=mock.Mock(side_effect=lambda deps: {(d.ecosystem, d.name): missing for d in deps}))
        return scan(self.root, online=True, registry=reg, osv_client=offline_stubs()[1])

    def test_package_from_a_private_index_is_not_called_invented(self):
        self.write("requirements.txt", "--index-url https://pypi.corp.example/simple\nacme-billing==2.1\n")
        self.write("web/package.json", '{"dependencies": {"@acme/ui": "^1.0.0", "left-padx": "^1.0.0"}}')
        self.write("web/.npmrc", "@acme:registry=https://npm.corp.example/\n")
        got = [(f.subject, f.severity, f.title, f.detail) for f in self.scan_missing().findings]
        self.assertEqual(got, [
            ("left-padx", "critical", "does not exist on npm", got[0][3]),
            ("acme-billing", "low", "not on PyPI", "installed from pypi.corp.example, which slopcheck does not query"),
            ("@acme/ui", "low", "not on npm", "installed from npm.corp.example, which slopcheck does not query"),
        ])

    def test_public_index_url_changes_nothing(self):
        self.write("requirements.txt", "-i https://pypi.org/simple\nacme-billing==2.1\n")
        self.assertEqual([f.severity for f in self.scan_missing().findings], ["critical"])


class SourceHygieneTest(unittest.TestCase):
    def test_no_bidi_or_invisible_characters_in_the_source(self):
        """Passes on 0.2.0 too: it guards against a tool writing real U+202E where an escape was meant."""
        repo = Path(__file__).resolve().parent.parent
        bad = {chr(c) for c in [*range(0x200b, 0x2010), *range(0x202a, 0x202f), *range(0x2066, 0x206a), 0xfeff]}
        for path in [*repo.glob("slopcheck/*.py"), *repo.glob("tests/*.py"), repo / "README.md"]:
            with self.subTest(path=path.name):
                self.assertFalse(bad & set(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
