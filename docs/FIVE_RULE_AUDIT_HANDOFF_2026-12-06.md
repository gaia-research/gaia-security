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
  - `run_gitleaks` adds `--ignore-gitleaks-allow`. Gitleaks 8.30.1 always loads `<source>/.gitleaksignore` and has no opt-out. So when the target root contains one (`os.path.lexists`, which also catches symlinks), the scan still runs and its findings are still returned. But the status stays `complete=False` / `config_validated=False`, with the note `Target-controlled .gitleaksignore present; suppression is not governed: incomplete coverage`. `gaia_security scan` therefore exits 2. Nested `.gitleaksignore` files were checked natively and are not loaded by 8.30.1.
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
