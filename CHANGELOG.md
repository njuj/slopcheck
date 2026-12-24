# Changelog

## 0.4.0

### Added
- `--sbom cyclonedx` (CycloneDX 1.6 JSON) and `--sbom spdx` (SPDX 2.3 JSON) print what the lockfiles pin: name, exact
  version, package URL, and the hashes and dependency relations the lockfile states. An inventory that is known to be
  incomplete says so in the document and on stderr. No network; the same input gives the same bytes.
- PATH can be a CycloneDX or SPDX 2 JSON file: its npm and PyPI packages get the name, registry and OSV.dev checks.
  Components from git, a path or a URL are not looked up and are listed in `skipped`; a `components` or `packages`
  value that is not a list is an error (exit 2). `repository_url` in an exported package URL is the host alone, since
  an index path can hold a token. A negative `SOURCE_DATE_EPOCH` is an error.

### Fixed
- A manifest or lockfile that could not be read (locked by another program, no permission, over 64 MB) was only a
  "could not parse" finding; it is now also listed in `skipped`. The finding no longer quotes the full path. An `.npmrc`
  and a folder that could not be read were not reported at all; they are now in `skipped`, so `complete` is false.
- npm aliases in `yarn.lock` and in a lockfileVersion 1 `package-lock.json` (`npm:real-name@1.2.3`) are listed and
  checked under the real package name, and pnpm versions without the peer suffix (`1.2.3_react@17.0.0`). OSV.dev was
  asked about the alias, or about a version that does not exist.

### Changed
- **Breaking for scripts that read the exit code:** an unexpected error ended with Python's exit code 1, which reads
  as findings. It now exits `2`, the error code, with the traceback (escaped) on stderr.

### Security
- Text from the scanned project (file names, code lines, package names, advisory summaries) is escaped for the
  terminal by Unicode category, not by a list of ranges: every control (Cc), format (Cf: bidi marks, zero-width and
  tag characters, U+00AD, U+061C), line or paragraph separator (Zl, Zp), lone surrogate (Cs) and code point
  unassigned in the running Python's Unicode (Cn) is shown as `\xNN`, `\uNNNN` or `\UNNNNNNNN`. Before, among
  others, tag characters, U+00AD, lone surrogates and unassigned code points reached the terminal raw. Private-use
  characters stay as they are; JSON output is unchanged.
- An unexpected error (a bug) printed Python's traceback raw, and a traceback can quote the input. Every line of it
  is now escaped the same way.
- A usage error repeated the offending argument raw (`unrecognized arguments: ...`), and a file name can start with
  `-`. The message is now escaped; argparse's wording and exit code 2 are unchanged.

## 0.3.1

### Output
- Text output: the severity symbols (heavy X, warning sign, bullet) are gone; the severity word carries
  the result, and detail and fix lines move two columns left to stay aligned. JSON output is unchanged.

## 0.3.0

### Security
- Line numbers: every lockfile and manifest parser counted newlines from the top of the file for each package,
  so the time grew with the square of the file size. A 20,000-package `package-lock.json` (5 MB) took 42 s,
  a 60,000-entry `yarn.lock` 113 s, a `package.json` with 30,000 dependencies more than 400 s. They now take
  0.1 s, 0.4 s and 0.15 s.
- `yarn.lock`: an entry with indented lines but no `version` line took exponential time in the entry pattern
  (14 lines: 29 s, and each extra pair of lines about 15 times longer). It is now linear.
- Line rules: `flask-debug`, `subprocess-shell` and `jwt-alg-none` backtracked quadratically on a long line
  (100 kB of `.run(`: 9 s, 1 MB: more than 400 s; files up to 1 MB are scanned). They now look at most 200 characters past the call;
  the worst 1 MB line measured takes 0.8 s.
- Manifests and lockfiles were read whole, whatever their size (a 300 MB lockfile: 600 MB peak). The limit is
  now 64 MB; a bigger file is reported as "could not parse lockfile: larger than 64 MB".
- A file of the wrong shape crashed the whole scan: a `package-lock.json` holding a list, a `Pipfile.lock` entry
  that is a string, a `poetry.lock` whose `package` is a table, a package name that is a number,
  `optional-dependencies` written as a list, a notebook cell that is not an object. Entries of the wrong type are
  skipped; a file of the wrong type is "could not parse".
- Deep nesting: a lockfileVersion 1 `package-lock.json` nested 1,200 levels (which `json` reads) overflowed the
  recursive walk, and a JSON or TOML file nested past Python's limit crashed the scan. The walk now uses a stack,
  and anything nested past the limit is "could not parse: nested too deeply".
- Links: `os.walk` follows Windows junctions, and a junction pointing at its own parent made every file appear
  31 times. Symlinks and junctions, to files or folders, are no longer followed and are listed as not scanned.
  Devices and FIFOs are listed too and never opened (0.2.0 read any of them with a source-file suffix; not
  measured here, as the probe machine has no FIFOs; the test runs on Linux and macOS in CI).
- Registry answers were read whole (a 400 MB answer: 800 MB peak), a PyPI answer without `releases` or an npm
  one without `versions` became a critical "does not exist", and answers of the wrong shape (a release list that
  is a list, a version map that is a list, an upload time that is a number, a download count that is a string)
  crashed the scan. An answer is now read in 1 MB chunks up to 64 MB, and one that is too big, too deep or of the
  wrong shape is "could not verify".
- OSV.dev: a batch answer with fewer results than packages was read as "no advisories" for the rest; one of the
  wrong shape or nested too deeply crashed the scan; one advisory that failed to load (a single 404) replaced
  every finding, known malware included, with "could not check". A short or reshaped batch answer is now "could
  not check"; an advisory that cannot be loaded is listed by id, its package is still reported (malware by its
  `MAL-` id), and the fix line says the advisory could not be read instead of claiming no fix exists.
- Terminal output: escape sequences, BEL, C1 controls, newlines and bidi marks in file names, code lines,
  package names and OSV summaries reached the terminal raw. They are printed escaped (`\x1b`, `\u202e`).
- Secrets: the `hard-coded framework secret key` rule quoted its line, so `SECRET_KEY = "..."` printed the key
  in full, and a token on a line another code rule quoted was printed up to the 70-character cut. Every value a
  rule would mask is now masked inside quoted lines and evidence. Values under 16 characters show nothing
  (`********`): a 12-character password showed its first 4.

### Detection
- Private indexes: `--index-url` / `-i` in a requirements file, and `registry=` / `@scope:registry=` in an
  `.npmrc` next to `package.json` or at the root, mark packages that install from somewhere else. When PyPI or
  npm does not list one, it is a low "not on PyPI / npm" instead of a critical "does not exist".
  `--extra-index-url` changes nothing: pip still consults PyPI.
- npm: an abbreviated document without versions is checked against the full document, which holds the unpublish
  record of an unpublished package.
- Look-alikes say how the name differs: one letter added, missing or changed, two neighbouring letters swapped,
  or a decorative prefix or suffix.
- Every finding has a `rule` id, a `confidence` (`confirmed`: a registry or OSV.dev said so, `strong`: a
  distinctive key format or a known import name, `heuristic`: a name resemblance or a line pattern) and the
  `evidence` it rests on.
- 0.2.0 and 0.3.0 were compared on 45 local projects and synthetic fixtures offline (1,073 findings, 884
  packages), and on 11 projects online with 474 recorded PyPI, npm and OSV.dev answers replayed to both. Every
  finding kept its severity, title, file and line. The differences: the look-alike wording, masked values, two
  dependency line numbers that now point at the right entry, and the private-index findings above.

### Output
- JSON `schema_version: 2`, additive only: `complete`, `skipped` (`file`, `reason`), and per finding `rule`,
  `confidence` and `evidence`, per dependency `private_registry`.
- Text output gains a `NOT SCANNED` section, and "nothing found" says when it only covers the files that were read.

### Known limitations
- OSV.dev pages a package's advisories when one answer cannot hold them; only the first page is read.
- Private indexes are recognised from requirements files and `.npmrc` only, not from `pip.conf`, environment
  variables, Poetry sources, uv indexes or `.yarnrc.yml`.
- The three bounded line rules miss a slip whose call and argument are more than 200 characters apart on one line.
- A symlinked source file is not scanned, even when it points inside the project.
- Lockfile and manifest line numbers come from searching for the entry's name; when the name also appears
  elsewhere (a `requires` block, a `scripts` entry), the line can point at the wrong mention.

### Tests
- `test_registry_results_flow_into_report` fixed "registered 2 days ago" to a date while the code reads the real
  clock, so it failed from 2026-11-30 on. It uses the clock now.

## 0.2.0

- Known malware and known vulnerabilities from OSV.dev, for declared dependencies and every package in
  `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock` and
  `Pipfile.lock`.

## 0.1.0

- First release: hallucinated and look-alike packages, import names used as package names, leaked secrets and
  code slips.
