# Project Review

- Reviewed commit: b0d3a201d2af85e255b4e48d6f6902cc48d40859
- Generated (UTC): 2026-12-05T15:32:29+00:00
- [Workflow run](https://github.com/pitinga/gradle-plugin-trivy/actions/runs/47536546209)
- Copilot CLI: GitHub Copilot CLI 1.0.121. Run 'copilot update' to check for updates.
- Method: static, read-only AI review; findings require human verification.
- Format validation: warnings (see workflow log); the AI response is retained.

I’m starting with the repository’s contracts and manifests, then mapping source and CI surfaces before inspecting implementation paths.

The implementation is coherent, but I’m narrowing findings around installer assumptions, input/output safety, and documentation drift before ranking them.

# Whole-Repository Static Review

## Executive Summary

The repository is structurally coherent and demonstrates strong attention to Gradle compatibility, native Trivy semantics, report integrity and installer verification. The implementation is generally focused and the automated coverage is broader than typical Gradle plugins.

The review identified six notable areas: pinned PATH executables are not validated against `trivyVersion`, archive extraction timeout handling may block indefinitely, output overwrite protection is incomplete for several file-valued options, sensitive native flags are exposed as Gradle task inputs, download data is buffered into memory, and troubleshooting documentation contains invalid or outdated configuration examples.

## Scope and Methodology

Inspected:

- Project and build documentation
- Build and Gradle plugin manifests
- All eight main source modules
- All four test modules
- Native contract and embedded plugin metadata
- Documentation, scripts and laboratory project
- Nine GitHub Actions workflows
- Release notes and changelog

Generated dependencies, binary assets and any `docs/ai-reviews` content were excluded. This was static inspection only; no builds, tests, downloads or external services were exercised.

## Architecture and Repository Assessment

The architecture matches the documented model:

- `TrivyPlugin` owns task and DSL registration.
- `TrivyTaskBase` isolates task execution from `Project`.
- `TrivyArguments` centralizes native contract mapping.
- `TrivyInstaller` performs resolution, verification and caching.
- `TrivyScanTask` handles targets and native process execution.
- `TrivyReportOutput` separates native reports from console presentation.

Gradle 8.14.3, 9.1.0 and 9.9.0 are represented in CI. Isolated Projects, configuration cache, Windows/Linux, TestKit and real Trivy integration are covered. The release and Plugin Portal workflows are appropriately separated.

The largest architectural concern is that installer and process behavior is difficult to isolate for edge-case testing because some process and network operations are embedded in static helpers.

# Findings

## 1. Pinned PATH executable is not checked against the requested Trivy version

**Severity:** Medium  
**Confidence:** High  
**Status:** Confirmed defect  
**Affected code:** `TrivyInstaller.resolve()` and `onPath()`, [TrivyInstaller.groovy:45-54](src/main/groovy/io/github/pitinga/trivy/TrivyInstaller.groovy#L45) and [TrivyInstaller.groovy:251-258](src/main/groovy/io/github/pitinga/trivy/TrivyInstaller.groovy#L251)

`preferInstalled=true` returns the first executable found on `PATH` without detecting or comparing its version. Thus, `trivyVersion='0.76.2'` can run an older or newer PATH binary and report it as the resolved CLI while bypassing the requested cache/download.

The README describes `trivyVersion` as the requested installed version and “pin for reproducible scans,” which is contradicted by this behavior.

**Impact:** Reproducibility and version-sensitive contract validation can fail silently.

**Recommendation:** When a stable version is pinned, detect the executable’s version and accept it only when it matches. Either fall back to cache/download or fail clearly with both requested and detected versions. Preserve the existing behavior for `trivyVersion='latest'` only if that is explicitly a preference rather than a pin.

**Regression tests:** Add unit or integration cases for matching pinned PATH binaries, mismatched pinned binaries, malformed `--version` output and `trivyVersion='latest'`.

## 2. Tar extraction timeout can block indefinitely

**Severity:** Medium  
**Confidence:** High  
**Status:** Confirmed defect  
**Affected code:** `extractBinary()`, [TrivyInstaller.groovy:174-182](src/main/groovy/io/github/pitinga/trivy/TrivyInstaller.groovy#L174)

The code reads all output from the `tar` process with `process.inputStream.getText(...)` before calling `process.waitFor(120, TimeUnit.SECONDS)`. Consequently, `getText()` can block indefinitely and the configured two-minute timeout is never reached.

**Impact:** A hung or filesystem-blocked tar process can stall Gradle task execution and prevent cleanup.

**Recommendation:** Drain the process stream concurrently or start waiting immediately with a timeout, then destroy a still-running process before reading remaining output. Keep stderr/stdout bounded and include a concise diagnostic on timeout.

**Regression tests:** Introduce a small injectable process abstraction and test process timeout, normal extraction failure and output exceeding the pipe buffer.

## 3. Report overwrite protection omits several file-valued native options

**Severity:** Medium  
**Confidence:** High  
**Status:** Confirmed defect  
**Affected code:** `TrivyPlugin.groovy:53` and `TrivyScanTask.groovy:122-127`

Only these option names are checked as local inputs:

- `input`
- `config`
- `ignorefile`
- `secretConfig`
- `ignorePolicy`
- `template`
- `kubeconfig`

Other native options that commonly identify local files or directories include `cacert`, `redisCa`, `redisCert`, `redisKey`, `helmSetFile`, `ansibleInventory`, `ansiblePlaybook`, and possibly `tfVars`. The overwrite check does not include these values.

**Impact:** A report path can overwrite a CA certificate, policy input, Redis credential, Helm values file or Ansible inventory before or during the Trivy process.

**Recommendation:** Extend the committed contract metadata with file/directory-valued option categories and derive `localInputs` from that metadata. At minimum cover the known Trivy file options and add the same protection for future options in `options`.

**Regression tests:** Test output equal to absolute and relative forms of each file-valued option, including `@`-prefixed values, collection values and missing files.

## 4. Credential-bearing native flags are retained as Gradle task inputs

**Severity:** Medium  
**Confidence:** High  
**Status:** Confirmed design risk  
**Affected code:** `nativeFlags` input, [TrivyScanTask.groovy:39-40](src/main/groovy/io/github/pitinga/trivy/TrivyScanTask.groovy#L39), and credential properties such as `password`, `registryToken` and `token`, [TrivyExtension.groovy:93-106](src/main/groovy/io/github/pitinga/trivy/TrivyExtension.groovy#L93)

The complete native argument list, including credentials if supplied through DSL or `options`, is declared as a Gradle `@Input` `ListProperty`. This makes credentials more visible to Gradle task-input inspection and configuration-cache storage than is appropriate.

The repository itself recommends `TRIVY_*` environment variables for secrets, which is a useful mitigation but does not remove the public credential properties.

**Impact:** Secret exposure can occur through task-input diagnostics, configuration-cache artifacts or build tooling.

**Recommendation:** Prefer environment-backed credentials, keep `nativeFlags` internal or otherwise non-public where possible, and ensure configuration cache stores no expanded secret values. Clearly document that DSL credential properties should be avoided in favor of `TRIVY_*` variables.

**Regression tests:** Add configuration-cache tests that inspect persisted task state for representative password/token values and verify those values are not logged or serialized.

## 5. Download payloads are fully buffered before disk writes

**Severity:** Medium  
**Confidence:** High  
**Status:** Confirmed resource-risk design  
**Affected code:** [TrivyInstaller.groovy:286-318](src/main/groovy/io/github/pitinga/trivy/TrivyInstaller.groovy#L286)

`fetch()` reads the entire response into `ByteArrayOutputStream`, enforces a one-gigabyte limit only after each read, and then returns a byte array. It also separately accumulates the final response and writes it again to disk.

**Impact:** A slow or adversarial response can use substantial heap and may terminate the Gradle daemon near the configured limit.

**Recommendation:** Stream archive downloads directly to a bounded temporary file while counting bytes and calculating a checksum. Retain the in-memory approach only for the small text and JSON payloads.

**Regression tests:** Add a streaming/transport abstraction test covering exact size limits, oversized responses, redirects and truncated responses.

## 6. Troubleshooting documentation contains invalid and stale configuration

**Severity:** Medium  
**Confidence:** High  
**Status:** Confirmed documentation defect  
**Affected code:** [TROUBLESHOOTING.md:1](docs/TROUBLESHOOTING.md#L1), [TROUBLESHOOTING.md:49](docs/TROUBLESHOOTING.md#L49), [TROUBLESHOOTING.md:89](docs/TROUBLESHOOTING.md#L89)

The file identifies itself and several instructions as version 0.1.4 although the repository is 0.1.5. More importantly:

- `exitCode = true` is invalid because `exitCode` is an integer native property.
- `version = 'latest'` is not a valid current public property; the installer selector is `trivyVersion`.

**Impact:** Users can copy examples that produce an unknown property or an argument-validation exception.

**Recommendation:** Update the troubleshooting guide to version 0.1.5, use `exitCode = 1` and use `trivyVersion = 'latest'`.

**Regression tests:** Extend the documentation checker to reject removed property names and validate example `exitCode` values against the native contract.

# Testing and Coverage Gaps

Existing unit tests cover defaults, contract parity, explicit false/zero, checksum parsing, report conversion and cache hash revalidation. TestKit covers JAR/task dependencies and CLI precedence. CI includes real Trivy and Isolated Projects scenarios.

Missing or weak coverage includes:

- PATH executable version mismatches.
- Pinning and cache coexistence behavior.
- Tar timeout and subprocess-draining behavior.
- Oversized HTTP responses and transport failures.
- Output overwrite protection for CA, Redis, Helm and inventory files.
- Secret persistence through configuration cache.
- Native scalar and collection validation for every contract type.
- Report detection when an existing report remains the same length and timestamp granularity prevents change detection.
- `config`, `filesystem` and targetless command combinations beyond the happy path.

# Security and Supply-Chain Review

The installer has several good controls:

- HTTPS-only download destinations.
- Redirect and host allowlisting.
- Official release checksum matching.
- SHA-256 revalidation of cached executables.
- ZIP extraction limited to the expected binary name.
- Unix archive extraction limited to the named binary.
- Concurrency locking and staging directory cleanup.
- No external dependencies beyond Gradle/Groovy/JUnit.

The archive does not contain independent cryptographic signatures or an SLSA/attestation verification layer. The project explicitly describes checksum verification rather than signing, which is appropriate for the documented threat model.

One supply-chain improvement is warranted: `ai-project-review.yml` installs `@github/copilot@latest`, creating an unpinned tool dependency. The Gradle and GitHub setup actions are major-version references rather than immutable commit SHAs. Pinning review and release tooling to reviewed commit SHAs would improve provenance and make release behavior more reproducible.

# Prioritized Improvement Roadmap

| Priority | Effort | Improvement |
|---|---:|---|
| 1 | Medium | Validate pinned PATH Trivy versions |
| 2 | Medium | Fix tar extraction timeout and stream handling |
| 3 | Medium | Expand report/input overwrite protection through contract metadata |
| 4 | Medium | Prevent credential values from becoming public task inputs |
| 5 | Medium | Stream archive downloads with bounded disk storage |
| 6 | Low | Update stale troubleshooting examples and version references |
| 7 | Medium | Add missing timeout, mismatch and overwrite regression tests |
| 8 | Medium | Pin GitHub Actions and npm tooling dependencies by commit SHA |

# Limitations

No tests or builds were executed, and no external dependency behavior or live Trivy/Gradle compatibility was reproduced. Installer network, GitHub redirect, release metadata and real scanner behavior are therefore not confirmed. No binary assets or generated dependency contents were inspected. Historical release notes were distinguished from current documentation and are not considered defects where they describe a previous release.
