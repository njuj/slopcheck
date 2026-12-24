# slopcheck

**Catch what AI coding assistants get wrong before it ships:** packages that don't exist, look-alikes of popular libraries, packages already known to be malware, vulnerable versions deep in your lockfile, leaked API keys, and the security slips that appear in generated code again and again. One command. Zero dependencies.

[![ci](https://github.com/njuj/slopcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/njuj/slopcheck/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.11%2B-00ff9c?labelColor=0b0f17)
![deps](https://img.shields.io/badge/dependencies-0-00ff9c?labelColor=0b0f17)
![license](https://img.shields.io/badge/license-MIT-00ff9c?labelColor=0b0f17)

<p align="center"><img src="docs/banner.svg" width="100%" alt="slopcheck: how it works"/></p>

<p align="center"><img src="docs/demo.svg" width="100%" alt="slopcheck running in a terminal"/></p>

## The problem: slopsquatting

LLMs regularly recommend packages that **do not exist**. In [a study of 576,000 code samples from 16 models](https://arxiv.org/abs/2406.10279), almost 20% of the recommended packages were hallucinated, and the same fake names came back again and again. Repeated fake names are predictable, so an attacker can register them on PyPI or npm and wait for someone to paste `pip install` from a chat window. The attack is called **slopsquatting**.

Plain typos (`reqeusts`), import names used as package names (`pip install cv2`) and decorated look-alikes (`python-openai`) open the same door. None of these fail loudly: they install whatever happens to own the name.

## What it looks like

```text
$ slopcheck my-vibe-app/

 slopcheck v0.2.0  ·  9 dependencies + 4 locked  ·  6 files  ·  online  ·  3.1s

 DEPENDENCIES
  CRITICAL package-lock.json:27  flatmap-stream  known malicious package
                                 Malicious Package in flatmap-stream (GHSA-9x64-5r7x-2q53, GHSA-mh6f-8j2x-4483, MAL-2025-20690) (installed through the lockfile)
                                 └ fix: remove it now, and treat any machine that installed it as compromised: rotate the secrets it could read
  CRITICAL package.json:7        axois  known malicious package
                                 Malicious Package in axois (GHSA-wpfc-3w63-g4hm, MAL-2025-15245)
                                 └ fix: remove it now, and treat any machine that installed it as compromised: rotate the secrets it could read
  CRITICAL package.json:8        react-secure-auth-hooks  does not exist on npm
                                 the name is unregistered (or was removed), so an AI likely invented it: anyone can register it and ship malware to everyone who copies this file
                                 └ fix: remove it, or find the real package name in the library's own docs
  CRITICAL package.json:9        event-stream  known malicious package
                                 Critical severity vulnerability that affects event-stream and flatmap-stream (GHSA-mh6f-8j2x-4483)
                                 └ fix: remove it now, and treat any machine that installed it as compromised: rotate the secrets it could read
  CRITICAL requirements.txt:3    reqeusts  does not exist on PyPI
                                 a look-alike of `requests` that nobody owns yet: anyone can register it and ship malware to everyone who copies this file
                                 └ fix: did you mean `requests`?
  CRITICAL requirements.txt:4    cv2  does not exist on PyPI
                                 `cv2` is the import name of `opencv-python`, and nobody owns it on PyPI yet: anyone can register it and ship malware to everyone who copies this file
                                 └ fix: did you mean `opencv-python`?
  HIGH     package.json:6        axios  34 known vulnerabilities in 1.7.0
                                 axios Vulnerable to Full Man-in-the-Middle via Prototype Pollution Gadget in `config.proxy`: CVE-2026-44494, CVE-2026-44495, CVE-2026-25639 and 31 more
                                 └ fix: upgrade to 1.20.0 or later
  …

 SECRETS
  CRITICAL .env:1  sk-p…****  OpenAI API key
                   └ fix: rotate it in the OpenAI dashboard and read it from an environment variable

 CODE
  HIGH     app.py:12     return db.execute(f"SELECT * FROM users WHERE id = {uid}").fetchone()  SQL built from strings
                         └ fix: use parameters: cursor.execute("... WHERE id = %s", (user_id,))
  HIGH     app.py:16     return requests.get(url, verify=False).json()  TLS verification turned off
                         └ fix: fix the certificate chain (or pass a CA bundle) instead of disabling verification
  …

 7 critical  ·  4 high  ·  2 medium  ·  1 low
```

This is real output against the live registries and [OSV.dev](https://osv.dev). `axois` is a one-letter swap of a library with over 140 million weekly downloads. slopcheck 0.1 could only call it a likely impersonator; OSV now lists it as confirmed malware (`MAL-2025-15245`). `flatmap-stream` never appears in `package.json`. It arrives through the lockfile as a dependency of `event-stream` 3.3.6, which is the 2018 attack that hid a wallet stealer in a package with two million weekly downloads.

## What it checks

**Dependencies** in `requirements*.txt`, `pyproject.toml` (PEP 621, PEP 735 groups, Poetry) and `package.json`, plus **every package a lockfile installs**: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (classic and Berry), `pnpm-lock.yaml`, `poetry.lock`, `uv.lock` and `Pipfile.lock`:

| Finding | Severity |
|---|---|
| package is **known malware** (OSV: OpenSSF malicious-packages `MAL-…`, GitHub malware advisories) | critical |
| pinned or locked version has **known vulnerabilities** (one finding per package, worst severity, nearest fixed version) | the advisory's |
| package does not exist on PyPI / npm (or was unpublished) | critical |
| not on PyPI / npm, but the file installs from a private index (`--index-url`, an `.npmrc` registry) | low |
| registered in the last 30 days | high |
| one typo or a decorative affix (`-py`, `python-`, `-sdk`…) away from a popular package, and little-known | high |
| npm package runs `preinstall` / `install` / `postinstall` scripts | high if new or look-alike, else medium |
| import name used as package name (`sklearn`, `cv2`, `yaml`, `PIL`, `jwt`, `dotenv`…) | medium |
| established package that is still one typo away from a popular one | low |
| npm package with under 100 downloads a week | low |

**Secrets** in every text file: AWS, GitHub, OpenAI, Anthropic, Stripe live, Slack and Google API keys, private keys, and hard-coded passwords and tokens. Values are **masked** in the output (`sk-p…****`) so the report itself is safe to paste into a ticket. A value shorter than 16 characters shows no characters at all (`********`), and a secret on a line that a code rule quotes is masked there too.

**Code** (Python, JS/TS, notebooks): Flask/Django debug on, hard-coded `SECRET_KEY`, `verify=False`, `rejectUnauthorized: false`, `yaml.load` without a safe loader, `pickle.loads`, `shell=True`, SQL built with f-strings / `%` / `+`, `eval` on input, CORS open to `*`, JWT `alg: none`, `jwt.decode` used as if it verified, `exec` with template strings, `innerHTML` / `dangerouslySetInnerHTML`, tokens in `localStorage`.

**Config:** a `.env` file that `.gitignore` does not cover.

## Validated against the real registries

| Project | Result |
|---|---|
| AI-style demo app (invented packages, typos, import-name mix-ups, leaked key, classic slips) | every planted problem found, plus a real 2019 squat (`axois`, now confirmed malware) and the `event-stream` → `flatmap-stream` attack through the lockfile |
| Three real Node projects (1,700, 1,376 and 176 locked packages) | vulnerable packages match `npm audit` **exactly**: 15 of 15, none missed, none extra. The 1,700-package project takes 9 s |
| Real Django + Next.js/shadcn stack, **48 legitimate dependencies** | 0 critical, 0 high, 0 medium · 1 low (`pyaml` vs `pyyaml`, which really is worth a second look) |

## Design decisions

- **Popular packages skip the network.** About 500 hand-curated well-known names are known to exist and to be what they claim, so only unfamiliar names are looked up. With npm's small *abbreviated* metadata instead of the full documents (which reach several MB for big packages), the 48-dependency scan went from 22 s to about 4 s.
- **Look-alike detection is deliberately conservative:** Damerau-Levenshtein distance 1 (a swapped pair counts as one typo), names under 5 characters skipped, scoped npm packages (`@org/x`) skipped because the scope owner controls them, and popular-vs-popular pairs such as `preact`/`react` never flagged.
- **Age and history decide the severity:** a look-alike with years of releases and real downloads is a *low* "double-check", but the same name registered last week is *high*.
- **An ignored `.env` is not scanned:** that file is exactly where secrets belong. One that `.gitignore` does not cover is flagged together with its contents.
- **Network errors are reported, never guessed:** an unreachable registry produces "could not verify", not a false *critical*. The same goes for an answer that is too big, nested too deeply or not shaped like a registry document: a PyPI answer without a release list is "could not verify", never "does not exist". An OSV.dev answer that does not hold one result per package is "could not check", never "no advisories"; one advisory that cannot be fetched is listed by id, and the others are still reported.
- **Private indexes:** a `requirements*.txt` with `--index-url` (or `-i`) pointing away from PyPI, and an `.npmrc` (next to `package.json` or at the root) that sets `registry=` or `@scope:registry=`, install from somewhere slopcheck cannot see. A package missing from the public registry is then a *low* "not on PyPI / npm", not a hallucination. `--extra-index-url` does not count: pip still consults PyPI, so a name nobody owns there stays *critical* (that is dependency confusion).
- **Malware and vulnerabilities come from [OSV.dev](https://osv.dev)**, one batch query for every package. A package with an exact version (pinned, or from the lockfile) gets every advisory for that version; one without gets the malware check only, because "has a CVE somewhere in its history" says nothing about the version you install. Advisories that are the same problem under several ids (GHSA, PYSEC, CVE) count once, and the suggested fix is the nearest fixed release on your version's own line.
- **Lockfile packages get the OSV checks only.** The name checks (hallucinated, look-alike, brand-new) stay on the dependencies you declared yourself; your lockfile's hundreds of transitive packages were chosen by maintainers, not by an AI.
- **Privacy:** only package **names and versions** go to the public PyPI, npm and OSV.dev APIs, never code or secrets. `--offline` sends nothing at all.

## How sure is it

Every finding in `--json` carries a `rule` id, a `confidence` and the `evidence` it rests on:

| Confidence | Means | Findings |
|---|---|---|
| `confirmed` | PyPI, npm or OSV.dev said so | known malware and vulnerabilities, does not exist, registered N days ago, install scripts, download count, could not verify / check |
| `strong` | a distinctive key format or a known import name | AWS, GitHub, OpenAI, Anthropic, Stripe, Slack and Google keys, private keys, import name used as package name |
| `heuristic` | a name resemblance or a line pattern: worth a human look | look-alikes, `hard-coded credential`, every code rule, `.env` not in `.gitignore` |

A look-alike says how the name differs, for example "one typo away from `requests` (two neighbouring letters swapped)" or "`openai` plus the decorative prefix `python-`". `evidence` holds the registry answer (`https://pypi.org/pypi/reqeusts/json: 404`), the advisory ids, or the matched text with secrets masked.

## Safety and limits

- **Read-only.** Nothing in the project is run, imported or installed. Only package names and versions leave the machine, and only to PyPI, npm and OSV.dev.
- **Links are not followed.** Symlinks and Windows junctions, to files or folders, are listed as not scanned; so are devices and FIFOs, which are never opened.
- **Bounded work:**

  | Limit | Value |
  |---|---|
  | source file scanned for secrets and slips | 1 MB |
  | manifest or lockfile parsed | 64 MB |
  | one registry or OSV.dev answer | 64 MB (the largest real ones seen: 26 MB for npm's abbreviated `next`, 10 MB for PyPI's `grpcio-tools`) |
  | nesting in JSON / TOML | Python's own limit; deeper is "could not parse" |

  A file that is not read is listed under `NOT SCANNED` with the reason, and in `--json` as `skipped`. A run that skipped a file, could not parse one, or could not reach a registry or OSV.dev has `"complete": false`, and its "nothing found" line says it only covers the files that were read.
- **No quadratic work on big files.** Lockfile and manifest line numbers no longer rescan the file for every package (a 20,000-package `package-lock.json` took 42 s in 0.2.0 and takes 0.1 s), and the three line rules that backtracked quadratically on a long line now bound the gap they search (see Limitations).
- **Terminal output is escaped.** Control characters and the Unicode marks that reorder or hide text (bidi overrides, zero-width characters) in file names, code lines, package names and advisory summaries are printed as `\x1b`, `\u202e`. Escaping goes by Unicode category: every control, format (bidi, zero-width, tag characters), line or paragraph separator, lone surrogate and code point unassigned in the running Python's Unicode; private-use characters are not escaped. JSON output escapes every non-ASCII character.

## Install

```bash
pip install git+https://github.com/njuj/slopcheck
```

## Usage

```bash
slopcheck                         # scan the current project
slopcheck path/to/app --json      # machine-readable
slopcheck --offline               # no network: name, secret and code checks only
slopcheck --fail-on medium        # stricter gate (default: high)
slopcheck --exclude "tests/*"     # skip paths (node_modules, venv, dist… are always skipped)
slopcheck --sbom cyclonedx        # print an SBOM of what the lockfiles pin (or: --sbom spdx)
slopcheck bom.json                # check the packages of a CycloneDX or SPDX 2 JSON file
```

Silence a reviewed line with a trailing `# slopcheck: ignore` or `// slopcheck: ignore` comment.

**Exit codes:** `0` nothing at or above `--fail-on` · `1` findings at or above it · `2` error (no such directory or file, a file that is not a readable SBOM, a bad option, or an unexpected error: its traceback, escaped, on stderr)

### SBOM export

`slopcheck PATH --sbom cyclonedx` prints CycloneDX 1.6 JSON and `--sbom spdx` prints SPDX 2.3 JSON to standard output, built from the lockfiles alone: no network, no findings, exit code `0` (`2` on an error).

- **Components:** name, exact version and package URL (`pkg:npm/%40babel/core@7.0.0`; PyPI names lower case with `-` for `_`; npm names keep their case). A package from a private index carries `repository_url`, one from git or a URL `vcs_url` or `download_url`. Users, passwords and query strings are removed from every URL. `repository_url` is the host alone, since some indexes put a token in the path (`https://pypi.fury.io/TOKEN/acme/`); a `vcs_url`, `download_url`, SPDX `downloadLocation` or distribution URL keeps its path, so a token written in that path stays: check before you share the document.
- **Hashes** only when the lockfile states them; npm's base64 `integrity` is converted to hex. A Python package with a hash per wheel and sdist lists each file as a CycloneDX `distribution` reference; SPDX has room for one file per package, so there they are left out, with a comment. `Pipfile.lock` hashes name no file and are left out when there are several, also with a note.
- **Relations** only when the lockfile states them: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock` and `uv.lock` do, `Pipfile.lock` does not. What the project itself requires is read from `package-lock.json` (version 2 and 3) and `uv.lock`. A component missing from the graph has unknown dependencies, not none.
- **Incomplete inventories are marked:** a manifest with dependencies in no lockfile beside or above it, a dependency file or folder that was not read, a link that was not followed, a lockfile entry without an exact version. CycloneDX gets `compositions` with `incomplete` and a `slopcheck:incomplete` property per reason, SPDX a document comment and `DEPENDS_ON NOASSERTION`; each reason is also printed on stderr. Paths left out with `--exclude` and the folders that are always skipped are not listed.
- **Same input, same bytes.** CycloneDX makes `serialNumber` and `timestamp` optional, so they are left out. SPDX requires a unique namespace and a creation time: the namespace is a hash of the content, and the time is 1970-01-01 with a comment that it is a placeholder. Set `SOURCE_DATE_EPOCH` (whole seconds, 0 or more; anything else is an error) to put a real time in either format. The project is named after its folder, so another folder name gives another document.

### SBOM check

`slopcheck FILE` reads a CycloneDX JSON or SPDX 2 JSON file. An SBOM does not say who chose a package, so every npm and PyPI component gets the checks of a declared dependency: name, registry and OSV.dev (name only with `--offline`). Components of other ecosystems or without a package URL are counted under `NOT SCANNED`, and so is a document that calls itself incomplete. A component marked as coming from git, a path or a URL (`vcs_url`, a `download_url` off the public registries, or the property `slopcheck:not-from-a-registry` set to `true`) is not looked up, and is counted under `NOT SCANNED`. A `components` or `packages` value that is not a list is an error (exit `2`). An SBOM found while scanning a directory is not read: it would list the lockfile's packages twice.

### As a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/njuj/slopcheck
    rev: v0.4.0
    hooks:
      - id: slopcheck
```

### In CI

```yaml
- run: pip install git+https://github.com/njuj/slopcheck
- run: slopcheck . --fail-on high
```

## Output

`--json` gives `version`, `schema_version` (2), `root`, `online`, `complete`, `skipped` (`file`, `reason`), `dependencies` and `locked` (name, ecosystem, file, line, version, `private_registry`…) and `findings` (severity, category, title, file, line, detail, fix, subject, `rule`, `confidence`, `evidence`). Schema 2 only adds keys to what 0.2.0 printed.

## Limitations

- A vulnerability is reported for the version installed, not checked for reachability: your code may never call the affected function.
- OSV.dev pages a package's advisories when one answer cannot hold them; only the first page is read. The first page decides "vulnerable", and in practice holds the malware entries.
- SBOM: the tests check the structure against the specifications' required fields; the output has not been validated with the official JSON schemas. SBOMs in XML, YAML, tag-value or SPDX 3 are not read. The direct dependencies in pnpm's `importers` are not read.
- Private indexes are recognised from `--index-url` in requirements files and from `.npmrc` only, not from `pip.conf`, environment variables, Poetry sources, uv indexes or `.yarnrc.yml`.
- Line rules bound the gap between a call and its argument to 200 characters (`app.run(... debug=True)`, `subprocess.run(... shell=True)`, `algorithms: [... "none"]`), so a slip spread wider than that on one line is missed. The worst line measured, 1 MB of `.run(` repeated, takes about 0.8 s.
- A symlinked source file inside the project is not scanned, even when it points inside the project; scan the target directly.
- Lockfile line numbers are found by searching for the entry's name from where the last one was found. When a name also appears elsewhere (a `requires` block, a `scripts` entry), the line can point at the wrong mention.
- Version ordering for the "upgrade to" hint is simplified (numeric parts, pre-releases first), not full PEP 440 / semver.
- Code rules are line-based regexes. A call split over several lines can slip through. They are tripwires for the most common slips, not a replacement for a SAST tool.
- The popular-package list is curated by hand: good at catching imitations of famous names, blind to look-alikes of niche ones.

## Layout

```
slopcheck/
├── manifests.py   requirements / pyproject / package.json parsing
├── names.py       popular lists, Damerau-Levenshtein look-alikes, import-name mix-ups
├── lockfiles.py   npm / yarn / pnpm / poetry / uv / Pipenv lockfiles: every installed name and version
├── osv.py         OSV.dev batch query: known malware and known vulnerabilities
├── sbom.py        CycloneDX / SPDX export and import, package URLs
├── registry.py    PyPI + npm lookups (threaded, abbreviated npm metadata)
├── deps.py        registry facts → findings and severities
├── rules.py       secret + code rules, masking, inline ignore
├── scanner.py     project walk, .env / .gitignore logic, notebooks
└── cli.py         argparse, renderer, exit codes
tests/             115 offline tests: registries and OSV are stubbed, secrets are assembled at runtime
```

```bash
python -m unittest discover -s tests -v
```

---

<sub>built by <a href="https://github.com/njuj">kira</a> · trust nothing, verify everything, including the code your AI wrote</sub>
