# Five-rule audit remediation handoff (2026-12-06)

Audit issue: [gaia-research/gaia-security#2](https://github.com/gaia-research/gaia-security/issues/2). Campaign umbrella: gaia-research/gaia-skill-tree#2668. Base: `02427a5` (default-branch tip). Proposed as a draft PR for review; **not merged or deployed**.

Independent review: pending (separate reviewer, recorded by campaign lead).

## Findings addressed
| ID | Finding | Result |
|---|---|---|
| F1 | Semgrep and Gitleaks silently honored target-controlled suppressions and Semgrep's built-in path ignores, yet reported `complete=true` | Fixed in the existing adapters. Regression checks in unit tests and the native smoke |
| F2 | The Gitleaks keyword-prefilter correction (f1a7069) had a regression test that could not catch the defect, and that test never ran in CI | Fixed: native test made discriminating; static validator now rejects rule `keywords` so lean CI catches the regression without a native binary |
| F3 | The Linux scanner smoke workflow did not trigger on scanner profile changes | Fixed: path triggers added; the smoke step now also runs the native Gitleaks unittest |

## Implementation
- `src/gaia_security/scanners.py`
  - `run_semgrep` adds `--disable-nosem` and `--x-ignore-semgrepignore-files`. The second flag is marked `[INTERNAL]`/experimental by Semgrep. A code comment ties it to the pinned 1.184.0 and says to re-verify it on any pin change. It also disables Semgrep's built-in default ignore list (`tests/`, `vendor/`, `dist/`, nested `test/`, ...).
  - `run_gitleaks` adds `--ignore-gitleaks-allow`. Gitleaks 8.30.1 always loads `<source>/.gitleaksignore` and has no opt-out. So when the target root contains one (`os.path.lexists`, which also catches symlinks), the scan still runs and its findings are still returned. But the status stays `complete=False`, with the note `Target-controlled .gitleaksignore present; suppression is not governed: incomplete coverage`. `config_validated=True`, because the central profile loaded and the native run succeeded (see the Nits response below). Aggregate completeness and the exit code depend only on `complete`, so `gaia_security scan` exits 2. Nested `.gitleaksignore` files were checked natively and are not loaded by 8.30.1.
- `src/gaia_security/registry.py`: `validate_gitleaks_config` rejects any `[[rules]]` entry that carries `keywords`. The message points at the regex-coverage reason.
- `tests/test_scanners_and_profiles.py`: three new tests.
  - Argv flags for both adapters.
  - The `.gitleaksignore` fail-closed path, at both the adapter level and the CLI (`scan` exit 2, receipt `complete=false`).
  - Rejection of a profile with `keywords`.
- `tests/test_gitleaks_native.py`: one spelling per file, so per-fragment keyword prefiltering cannot mask a partial list. The test also asserts the expected 54/36 split and that every file was detected.
- `scripts/scanner-smoke.py`: the positive target now also contains:
  - SAST copies under `tests/` and `vendor/`;
  - a `suppressed/patterns.py` with `# nosemgrep` on both lines;
  - a `suppressed/credential.txt` dummy key marked `# gitleaks:allow`.

  Each of these must be reported at its exact path. The terminal-leak check also covers the second dummy value.
- `.github/workflows/scanner-smoke.yml`: adds `profiles/**` and `tests/test_gitleaks_native.py` to the `pull_request` paths.
- `.github/workflows/manual-comprehensive-scan.yml`: the existing opt-in `validate_fixtures` step now runs `python3 -m unittest -v tests.test_gitleaks_native` after the smoke script. The smoke script requires gitleaks on PATH, so the native test cannot be silently skipped there. No new workflow, secret, artifact upload or runner type is added.
- `governance/SCANNER_STANDARDS.md`: one sentence. Target-controlled suppressions are never honored, and a target-root `.gitleaksignore` makes Gitleaks incomplete.

No baseline profile was weakened, no detector removed, and no new framework, receipt format or skill was added.

## Validation evidence
Environment: Linux x86_64, Python 3.13.18. The pinned scanners came from `scripts/install-scanners.py`, which checked SHA-256 (gitleaks v8.30.1, osv-scanner v2.7.0, trivy v0.76.2). `semgrep==1.184.0` came from pip, in an isolated venv. No credentials were used.

Reproduction before the fix:
- A synthetic committed git target had origin `gaia-research/demo-target` and the same pickle/`shell=True` snippet in `src/`, `tests/`, `vendor/`, `dist/` and `pkg/a/test/`.
- `gaia_security scan --scanners semgrep-ce` reported only `src/app.py` (2 findings).
- `# nosemgrep` dropped one; a `.semgrepignore` dropped `src/`.
- `# gitleaks:allow` dropped the dummy credential (0 findings).
- A target `.gitleaksignore` with the absolute fingerprint emptied the Gitleaks report.
- Every case returned `complete=true`, exit 0, empty note.

After the fix, the same script gave:
- Semgrep: 10 findings across all 5 files in every case (plain, `nosemgrep`, `.semgrepignore`).
- `gitleaks:allow`: still reported, complete.
- `.gitleaksignore`: exit 2, `complete=false`, with the note above.

| Check | Command | Before fix | After fix |
|---|---|---|---|
| Lean suite (no scanners on PATH) | `PYTHONPATH=src python3 -m unittest discover -s tests` | 51 tests | `Ran 54 tests ... OK (skipped=1)` |
| Suite with pinned gitleaks on PATH | same, `PATH=<pinned tools>:$PATH` | n/a | `Ran 54 tests ... OK` (native test not skipped) |
| Config validation | `python3 -m gaia_security validate-configs` | exit 0 | exit 0 |
| Selftest | `python3 -m gaia_security selftest` | exit 0 | exit 0 |
| F1 unit tests against pre-fix `scanners.py` (`git stash` of that file only) | `python3 -m unittest tests.test_scanners_and_profiles` | `FAILED (failures=2)`: `'--disable-nosem' not found`, and `.gitleaksignore` case complete | `OK` |
| F2 static gate, scratch copy with the `84c435c` profile (pre-fix keywords) | `validate-configs` | exit 0 (defect undetected) | exit 2: `Rule gaia-mcp-bearer-token has keywords ...` |
| F2 lean suite, same scratch copy | `unittest discover -s tests` (no gitleaks) | `OK (skipped=1)` | `FAILED (failures=3, skipped=1)`: new keyword test, `test_profiles_required`, `test_cli_config_and_selftest` |
| F2 native test, same scratch copy | `PATH=<pinned gitleaks>:$PATH python3 -m unittest tests.test_gitleaks_native` | `OK` (defect undetected) | `AssertionError: 8 != 54` |
| F2 native test, current profile | same | n/a | `OK` (90 detections: 54 MCP, 36 session) |
| Extended smoke, fixed code | `RUNNER_TEMP=<scratch> python3 scripts/scanner-smoke.py` | n/a | all 8 native-fixture checks pass (gitleaks positive 2, semgrep positive 8), native-incomplete passes, wrapper `success` passes (see limitation) |
| Extended smoke, all pre-fix code (scratch copy) | same | n/a | fails: `Custom token fixture not found` |
| Extended smoke, only Semgrep flags reverted (scratch copy) | same | n/a | gitleaks checks pass, then fails: `SAST fixture not found` |
| Workflow YAML parse | `yaml.safe_load` over `.github/workflows/*.yml` | n/a | ok |

## Real-usage exercise
`gaia_security scan --scanners semgrep-ce` ran against a local clone of `gaia-research/gaia-skill-heaven` at `d955e64`. Only counts were recorded. Reports were kept in owner-only scratch and deleted afterwards.
- Pre-fix: 319 candidates in 75 files, 0 of them under `test(s)/vendor/dist/build` directories.
- Post-fix: 406 candidates in 98 files, 23 of them under those directories.

Both runs were already `complete=false` (exit 2), because Semgrep reports parse errors on that repository. That is the existing, honest partial-coverage behavior and is not changed here. These are pending candidates, not validated vulnerabilities.

## Findings not addressed
None. F1, F2 and F3 all reproduced and were remediated.

## Limitations
- The `restricted-wrapper` `missing`/`failure`/`malformed` smoke cases could not complete in this sandbox. Their isolated PATH symlinks `rm`, and here `rm` resolves to a session safety guard, so the wrapper's own cleanup is refused (`Wrapper cleanup receipt absent`). The same failure happens with this PR's changes removed, and none of this PR's changes touch the wrapper. The hosted Linux scanner smoke on the PR is the authoritative run.
- `--x-ignore-semgrepignore-files` is an internal Semgrep flag. A Semgrep upgrade could rename or remove it. The comment and this note ask for re-verification on any pin change; an unknown flag would make Semgrep fail, which the adapter already reports as incomplete, not clean.
- In a non-git target directory, Semgrep now also scans directories such as `node_modules/` that its default ignore list used to skip. Git targets are unaffected for untracked or gitignored paths. The standards already ask for clean committed checkouts.
- The CodeQL, OSV and Trivy adapters were not changed. The audit's counter-check found that OSV honors the central config and that the tested Trivy inline form was not honored.

## Owner decisions
- **`.gitleaksignore` policy (Marco).** The recommended default implemented here is fail-closed: a target-root `.gitleaksignore` makes the Gitleaks result incomplete (exit 2). This follows `governance/TRIAGE_AND_REMEDIATION.md` §B and `SCANNER_STANDARDS.md`. The alternative is report-only: keep `complete=true` and only add a note. That keeps scans green for repos that commit a `.gitleaksignore`, but lets the target suppress findings without review. Marco decides which one to keep.
- Whether Semgrep findings that now surface in previously ignored `tests/`/`vendor/` paths of onboarded repositories need a triage pass. They enter as pending candidates under the existing Stage B process.

## Founder verdict round (2026-12-06)
The founder approved this PR. The verdict asked for three things: resolve the review nits, complete the hosted scanner smoke, and run a targeted Stage B triage of newly surfaced candidates. Settled rulings are kept as they are. A target `.gitleaksignore` makes coverage incomplete, never clean. There is no remediation campaign and no autonomous remediation, and the existing disposition process is unchanged.

### Nits response
- **Native smoke for `.semgrepignore`, `dist/` and the target `.gitleaksignore` (fixed).** `scripts/scanner-smoke.py` changed in two ways.
  - The positive target now commits a `.semgrepignore` that names every positive path (`patterns.py`, `tests/`, `vendor/`, `dist/`, `suppressed/`). It also holds a `dist/patterns.py` copy. All 5 files x 2 rules (10 Semgrep findings) must still be reported.
  - A new native negative-path case adds a target whose `.gitleaksignore` suppresses its own dummy credential, using the absolute `file:rule:line` fingerprint. It requires CLI exit 2, `complete=false` in both the receipt and the report, an executed but incomplete Gitleaks status, the `.gitleaksignore` note, 0600 evidence and no dummy value in the terminal. Locally, Gitleaks native exit 0 with 0 findings confirmed that the suppression really takes effect, and the CLI still reported exit 2.
  - Mutation checks on scratch copies: removing `--x-ignore-semgrepignore-files` alone makes the smoke fail with `Positive/negative fixture result mismatch`, because the `.semgrepignore` hides every Semgrep positive. Disabling the `.gitleaksignore` detection makes it fail with `Unexpected smoke command exit status`.
- **`config_validated` vs completeness (fixed for Gitleaks).** In `run_gitleaks`, `config_validated=True` now means that the central profile loaded and the native run succeeded. `complete` stays `False` when a target `.gitleaksignore` is present. The unit test asserts both values. Aggregate completeness and the exit code depend only on `complete` (`reporting.py`, `cli.py`), so the fail-closed ruling still holds.
  - The shared `_run` adapter was left unchanged on purpose. There, `config_validated` stays tied to `complete`, because a Semgrep run that reports errors cannot tell config errors from target parse errors.
- **Local wrapper limitation.** No change was needed. The local smoke ran every native-fixture check, both `native-incomplete` cases and wrapper `success`. It then stopped at the known sandbox `rm` guard. The hosted smoke below is authoritative.
- Local suite: `Ran 54 tests ... OK (skipped=1)`. With pinned Gitleaks on PATH, `tests.test_gitleaks_native` ran and passed. `validate-configs` and `selftest` passed.

### Hosted scanner smoke
- Code head: `1bdbd9bb7a201f5a9b807df2fd04998eb52f3b0c`. The PR-scoped workflow was triggered by the `scripts/scanner-smoke.py` change, so no manual dispatch was needed.
- **[Linux scanner smoke run 47670819552](https://github.com/gaia-research/gaia-security/actions/runs/47670819552): SUCCESS** (job `smoke / scan`).
  - Runner: hosted `ubuntu-26.04`.
  - Scanners: the real installer SHA-256-verified Gitleaks 8.30.1, OSV-Scanner 2.7.0 and Trivy 0.76.2, and `semgrep==1.184.0` was installed.
  - Native fixtures: all 8 passed. Positives: Gitleaks 2, OSV 12, Trivy 1, Semgrep 10 (`.semgrepignore`, `dist/`, `tests/`, `vendor/` and `nosemgrep` all still reported). Every negative returned 0.
  - New `native-incomplete` Gitleaks `target-gitleaksignore` case: exit 2, native 0, 0 findings, `complete=false`.
  - Semgrep invalid-config case: native 7, exit 2.
  - All four `restricted-wrapper` cases passed (success 0; missing, failure and malformed 2) with `cleanup:true`, followed by `smoke-scratch-cleanup` and the wrapper cleanup receipt.
  - The native Gitleaks unittest ran (1 test). The artifact API returned `total_count=0`.
- **[Foundation checks run 47670819492](https://github.com/gaia-research/gaia-security/actions/runs/47670819492): SUCCESS**, `Ran 54 tests ... OK (skipped=1)`.
- The later commits only record these results in this handoff. GitHub checks the `pull_request` path filter against the whole PR diff, so the smoke also re-runs on those docs-only heads. [Run 47670977952](https://github.com/gaia-research/gaia-security/actions/runs/47670977952) on `0c88d85` succeeded with the same 15 check receipts.

### Stage B triage of newly surfaced candidates
**Correction (2026-12-06, after independent review).** An earlier version of this section reported 62 newly surfaced candidates in 6 groups. That was wrong for Skill Heaven. Its adapter reports were degraded: they held 160 and 204 Semgrep evidences instead of 319 and 406, most likely because the scans ran concurrently. That round missed 43 candidates, all in one fixture file, including a whole rule group (`dom-xss-innerhtml`) for Skill Heaven. The scans below were re-run strictly one at a time, each run twice. Both runs gave identical results. Skill Tree is unchanged (18).

Scope:
- Read-only scans of clean local snapshots of the onboarded targets' `main`:
  - `gaia-research/gaia-skill-tree` at `0e3320886ffd415de3abbc5340a34ca96dbc2d10`
  - `gaia-research/gaia-skill-heaven` at `2d8530f3662fb515ee633a4d59ae4e23e95ccbad`
- Scanners: Gitleaks 8.30.1, freshly installed with `scripts/install-scanners.py` (release-asset SHA-256 verified), and `semgrep==1.184.0`, freshly pip-installed into a new isolated venv.
- Adapter code: base `02427a5` (default branch) and this branch, each taken with `git archive` into a separate directory. The Semgrep profile is byte-identical in both.
- Reports stayed in owner-only scratch (umask 077) outside every worktree. This section records only counts, rule names, directories and file names. No candidate payloads or secret values are recorded.

Method (reproducible):
1. Clone each target from a local clone with `--no-checkout`, then check out the pinned commit. `git status --short` must be empty.
2. For each code snapshot (`base`, `head`) and each target, run one scan at a time, never in parallel:
   ```bash
   umask 077; export PATH=<tools>:<semgrep-venv>/bin:$PATH TMPDIR=<per-run scratch>
   cd <code snapshot> && GAIA_SECURITY_ROOT=$PWD PYTHONPATH=$PWD/src python3 -m gaia_security scan \
     --repo gaia-research/<target> --path <target snapshot> --scanners gitleaks,semgrep-ce \
     --output-json <scratch>/<code>-<target>.json
   ```
   Every run exits 2. That is Semgrep `complete=false` from existing `PartialParsing` errors; Gitleaks is `complete=true` in all runs.
3. Compare evidence keys `(scanner, rule_id, file_path, line_start)` as multisets: newly surfaced = head − base, removed = base − head.
   ```python
   import json, collections
   def keys(p):
       d = json.load(open(p))
       return collections.Counter((e['scanner'], e['rule_id'], e['file_path'], e['line_start'])
                                  for f in d['findings'] for e in f['evidences'])
   new = keys('head-<target>.json') - keys('base-<target>.json')
   ```
4. Cross-check: run `semgrep scan --metrics=off --disable-version-check [--disable-nosem --x-ignore-semgrepignore-files] --config profiles/semgrep/gaia-security.yml --json <target>` directly on each target. Do this without the two new flags (base) and with them (head), and count `paths.scanned` and `results`.
5. Map each new evidence key to its head-report finding, then compute its evidence digest with `gaia_security.contracts.evidence_digest` (see `docs/TRIAGE_RECORDS.md` §3).

Reconciliation:

|Target|Semgrep files scanned (base → head)|Semgrep evidences (base → head)|Newly surfaced|Removed|Gitleaks evidences (base = head)|
|---|---:|---:|---:|---:|---:|
|Skill Tree|797 → 1,296 (+499; 480 under `tests/`)|331 → 349|**18**|0|181|
|Skill Heaven|603 → 805 (+202; mostly `packages/*/test/` and `test/`)|319 → 406|**87**|0|188|
|**Total**| | |**105**|0| |

- Direct Semgrep runs reproduce the same scanned-file and result counts. No previously reported evidence disappeared, and every newly surfaced evidence is a Semgrep candidate.
- Each newly surfaced evidence forms its own finding. That gives 105 new canonical `GSEC-*` IDs; none existed in the base report, and none mixes old and new evidence.
- Neither target contains `nosemgrep` or `gitleaks:allow` markers, a `.semgrepignore` or a root `.gitleaksignore`. Every new candidate therefore comes from Semgrep's former default path ignores.
- Semgrep coverage on both targets stays `complete=false` (exit 2) because of native parse errors. That is existing, disclosed partial coverage, and candidates in unparsed regions are unknown.

Per rule: Skill Tree `dynamic-regexp-construction` 10, `dom-xss-innerhtml` 5, `dangerous-exec-eval` 2, `subprocess-shell-true` 1 (= 18). Skill Heaven `dynamic-regexp-construction` 45, `dom-xss-innerhtml` 42 (= 87).

**105 newly surfaced Semgrep candidates, 7 groups, all `pending_validation`:**

|Group|Repo|Rule|Count|Location class|Proposed reading (not approved)|
|---|---|---|---:|---|---|
|T1|Skill Tree|`dynamic-regexp-construction`|10|`tests/test_trust_lifecycle.js` (9), `tests/test_evidence_provenance.js` (1): assertions|Candidate, not a vulnerability. Patterns come from repository constants, fixtures and token lists in Node test assertions. No attacker-supplied pattern and no shipped path.|
|T2|Skill Tree|`dom-xss-innerhtml`|5|`tests/test_trust_lifecycle.js` (4), `tests/test_challenge_surfaces.js` (1): mock mounts|Rule false positive. The writes go to plain test objects and a minimal fake DOM with constant strings, not to a browser DOM sink.|
|T3|Skill Tree|`dangerous-exec-eval`|2|`tests/upstream_watcher/`|Genuine pattern, no boundary. One evaluates an AST-transformed workflow condition from repository YAML with empty builtins. The other executes a module from the repository's own `main` blob. Inputs are repository-controlled and run only in tests and CI, where a contributor who can change them can already change the tests.|
|T4|Skill Tree|`subprocess-shell-true`|1|`tests/test_packaging.py`|Genuine pattern, no injection. The shell pipeline is a constant string with no interpolation.|
|H1|Skill Heaven|`dynamic-regexp-construction`|42|`packages/core/test/fixtures/impeccable-skill/scripts/` (20 files, including 1 in `live-browser.js`)|Duplicate class. This is a pinned older snapshot of the third-party impeccable skill, used as a census and door test fixture. 41 of 42 share rule and file with the previously reported `.agents/`, `.claude/` and `.github/skills/impeccable` copies. 40 of 42 have a matched source line identical to one already reported there, and 4 match an existing finding's line exactly. The other two use constants only: `context-signals.mjs` (keys are literals in the same function; no canonical counterpart) and an `escapeRegExp`-wrapped constant in `live/sveltekit-adapter.mjs`. Several other sites also escape input; the rest interpolate tag, attribute or token names read from local project files.|
|H2|Skill Heaven|`dynamic-regexp-construction`|3|`packages/core/test/*.test.ts` (2), `test/agent-plugin.test.ts` (1)|Candidate, not a vulnerability. Patterns are digests, surface names or contract-schema patterns inside test assertions.|
|H3|Skill Heaven|`dom-xss-innerhtml`|42|`packages/core/test/fixtures/impeccable-skill/scripts/live-browser.js`|Duplicate class, same fixture as H1. All 42 share rule and file with the canonical impeccable copies. 40 of 42 have an identical matched line already reported there; the other 2 assign constant literal strings. Sub-readings: **H3a, 27:** empty clears, constant icon/SVG markup or literals, and one icon lookup in a map filled from the skill's own command vocabulary, which the skill serializes into the page together with the script. Rule false positives on their own. **H3b, 8:** interpolation wrapped in `escapeHtml`, `cssSafe` or a numeric length. Mitigated. **H3c, 7:** HTML from local project data in the dev-only live overlay: a round-trip of the page's own `innerHTML`, component HTML from the project's design files rendered into a shadow root, and `DESIGN.md` text through the escape-first `inlineMd`/`renderMarkdown` helpers, whose link `href` does not restrict URL schemes. The design data is fetched from the skill's token-gated localhost server. Reachability and boundary are **null** and follow the canonical-copy review.|

Count check: T 10+5+2+1 = 18. H 42+3+42 = 87. H3a+H3b+H3c = 27+8+7 = 42. Total 105. Every newly surfaced candidate belongs to exactly one group; the grouping script stops on any candidate it cannot place.

Stage B answers, by group (unknown stays null):
- **Q1 genuine scanner observation:** yes for all groups. The rule matched as written. For T2 and H3a the sink is not a DOM or the value is constant.
- **Q2 reachable in a shipped or build-time context:** T1–T4 and H2 run only in the test suites and CI. They are build-time but not shipped. Skill Tree's `tests/` are outside the packaged CLI.
  - H1 and H3 shipped status is **null**. The fixture tree is resolved, copied and measured as a skill by Skill Heaven tests. I found no test that executes its scripts, but did not trace this exhaustively. Skill Heaven's root workspace is `private: true` and there is no npm publish workflow, but `packages/core` has no `files` allowlist. The same code in the repository-level impeccable copies is a separate, earlier pending finding set.
- **Q3 boundary and attacker influence:** none identified for T1–T4, H2, H3a and H3b. Their inputs are repository-authored constants or escaped. H1 and H3c are null. Their data comes from local project files (`DESIGN.md`, the design sidecar, the page under edit) in the developer's own dev-only overlay, so changing it already requires write access to that project. They belong with the canonical impeccable copies.
- **Q4 exploitation plausible:** not plausible for T1–T4, H2, H3a and H3b under realistic constraints. H1 and H3c are null, pending the canonical-copy review.
- **Q5 mitigations:** T3 uses empty builtins and AST rewriting. H3b and several H1 sites escape input. `inlineMd` escapes before reinserting tags, but it does not check link schemes. No coverage evidence was collected beyond reading the code.
- **Q6 duplicate:** in substance, 41 of 42 H1 and 42 of 42 H3 candidates duplicate the already-pending impeccable-copy findings: 83 of 84 fixture candidates. The canonical finding should be chosen by the human reviewer. The other groups are new, with repeated patterns grouped as shown.

**Nothing newly surfaced is an actual vulnerability on current evidence.** These are candidates, not confirmed vulnerabilities. Three readings stay null rather than cleared: H1 and H3 shipping status, and H1/H3c reachability, which follow the canonical impeccable-copy review. The unrestricted link scheme in `inlineMd` is a hardening observation that belongs to that upstream third-party code. Under the founder ruling it is not remediated here.

Where the dispositions are recorded:
- `registry/dispositions.json` is unchanged and still empty. It is the existing disposition location, and its entries are approvals. `schemas/dispositions.schema.json`, `docs/TRIAGE_RECORDS.md` and `governance/TRIAGE_AND_REMEDIATION.md` require an attributable human reviewer, evidence references, a `disposition_id` and an expiry for each entry. An agent may prepare a review entry, but may not approve one, and no reviewer identity, approval or date may be invented. The founder ruling keeps that process unchanged.
- The readings above are therefore proposals in the existing vocabulary:
  - T1, T3, T4 and H2 (16) are candidates for `test_fixture_excluded`.
  - T2 (5) is a candidate for `false_positive`.
  - H1 and H3 (84) are candidates for `duplicate_of` the canonical impeccable-copy findings. Their disposition is left to that review.
- Per-finding review-entry drafts are kept only in owner-only local scratch, outside every worktree, for a human reviewer: **105 entries**, one per newly surfaced finding. Each holds the canonical `GSEC-*` finding ID, the full evidence SHA-256, the clean source commit, the group/sub-group, the proposed disposition and, for fixture entries, candidate `duplicate_of` IDs, which 83 of 84 have. `reviewer`, `expires_at` and `disposition_id` are null.
- Nothing was fixed, filed or dismissed in any other repository. No GitHub alert state was touched.
