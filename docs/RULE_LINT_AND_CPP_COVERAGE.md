# Rule lint baseline and C++ coverage

Adopted from the `release/1.4.2026.1126` line on 2026-12-20 and re-based on this trunk. The
baseline was rebuilt for the 539-rule catalog; the GitHub workflow that ran these steps on
the release line is not part of this trunk yet (plan item D2).

## Rule lint warning baseline

The production catalog has 539 rules and 27 lint warnings: 8 score-band warnings, 17 ATT&CK
metadata warnings and 2 compatibility-ID warnings. The reviewed `(rule ID, warning code)`
pairs and their evidence are in `scripts/rule_lint_warning_baseline.json`.

No rule JSON was changed for this baseline. The current score bands either have explicit
rule/source evidence, or their emitted-value range is wider than the specific 50–54 lint
overlap. Tightening a regex based only on the linter suggestion could change behavior for
supported scores or imply a new discrete-score contract. ATT&CK metadata was left empty
where no mapping is established in the rule text; IDs are retained where tests or comments
establish compatibility.

Run the baseline gate from the repository root after building `edr_rule_lint`:

```sh
python scripts/test_rule_lint_baseline.py
python scripts/check_rule_lint_baseline.py \
  --baseline scripts/rule_lint_warning_baseline.json -- \
  build/edr_rule_lint rules/rules.json --json
```

On Windows, replace the executable path with the Ninja build output, for example
`build/edr_rule_lint.exe`. The gate requires valid linter JSON, a successful linter exit and
no lint errors. It fails for any newly observed `(ruleId, code)` warning pair; a known pair
may disappear without updating the baseline. New warnings must be reviewed and have a reason
before the baseline is expanded.

Verified on 2026-12-20 against `codex@43675f1` plus the working tree: the gate reports
"27 warnings, 27 known warning keys", and the release line's 23-key baseline is rejected for
exactly the five pairs this trunk added (`EDR-534`, `EDR-535`, `EDR-539`, `EDR-540`,
`EDR-541`). The gate is not yet wired into `scripts/ci_windows.ps1`; that wiring waits for the
serial CMake/main integration pass.

## Windows coverage report

The PowerShell collector uses OpenCppCoverage 0.9.9.0 to report lines in `user/` and
`common/` reached by `edr_native_tests`. It runs CTest under the coverage process with child
tracking, and emits Cobertura XML plus HTML. The tool's CLI supports repeated
`--sources`/`--modules` options and multiple export formats; this repository script passes
each source root as its own option.

OpenCppCoverage can be installed on a hosted Windows runner with the pinned Chocolatey
package:

```powershell
choco install opencppcoverage --version=0.9.9.0 --yes --no-progress
```

The native test executable must be built with Debug PDB information. A Release build does not
guarantee those symbols. Use a separate Debug build directory for coverage, then build
`edr_native_tests` and run:

```powershell
cmake -S . -B build-ci-coverage -G Ninja `
  -DCMAKE_BUILD_TYPE=Debug -DEDR_IMONITOR=OFF -DBUILD_TESTING=ON
cmake --build build-ci-coverage --target edr_native_tests --parallel 4
ctest --test-dir build-ci-coverage -N
./scripts/collect_cpp_coverage.ps1 `
  -BuildDirectory build-ci-coverage `
  -OutputDirectory "$env:RUNNER_TEMP\edr-cpp-coverage"
```

Pass `-DCMAKE_SYSTEM_VERSION` when the default Windows SDK of `scripts/ci_windows.ps1` is not
usable on the machine. The report is observational and does not gate the build. This script
has only been syntax-checked on this trunk: OpenCppCoverage is not installed on the
development machine, so no coverage numbers are claimed here.

## Portable Linux coverage probe

Use GCC/gcov to measure the platform-neutral event bus and rule lint units.

```sh
bash scripts/collect_portable_cpp_coverage.sh "${TMPDIR:-/tmp}/edr-portable-cpp-coverage"
```

The script builds and runs both unit suites, then writes `summary.txt` and per-source `.gcov`
files to the requested output directory. It has only been syntax-checked (`bash -n`) on this
trunk; the percentages reported by the release line belong to its own source and are not
repeated here.

Tool references: [OpenCppCoverage command-line reference](https://github.com/OpenCppCoverage/OpenCppCoverage/wiki/Command-line-reference) documents repeated source/module filters, child process collection, and Cobertura/HTML exports. [Release 0.9.9.0](https://github.com/OpenCppCoverage/OpenCppCoverage/releases/tag/release-0.9.9.0) and the [Chocolatey package](https://community.chocolatey.org/packages/opencppcoverage/0.9.9.0) provide the pinned Windows tool build.
