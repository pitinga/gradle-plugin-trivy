# 0.1.5 (development)

- Native CLI contract: 131 properties; generic commands and options; no legacy aliases.
- Keep rootfs/JAR by default and support source scans, native defaults and formats.
- Revalidate cached executable hash, improve input/report protection and validate real CLI help.

# Changelog

## 0.1.6

- Reject duplicate or conflicting official checksum entries and test the shared-cache permission fallback.

- Bound Unix TAR executable extraction, reject duplicate or non-regular members, and remove partial output.
- Validate release JAR implementation descriptors and tagged changelog entries; expand offline provenance tests.

- Bound Windows executable extraction using ZIP entry size and actual streamed bytes; preserve unrelated files and clean partial output.

- Reject explicit credential-bearing custom headers when configuration cache is active; verify repeated failure and normal log non-disclosure.

- Stream release archives directly to a bounded staging file before SHA-256 verification.
- Enforce the extraction process deadline without waiting for diagnostic output EOF.
- Add regression tests for bounded streaming, truncation, process timeout and verbose output.
- Correct troubleshooting examples and version references.

## 0.1.4 — 2026-11-11

- **Native Trivy reports:** replace the custom ASCII-only vulnerability template with Trivy's built-in `table` (new default) and `json` formats; the obsolete `outputStrategy` laboratory option is not included.
- **Native UTF-8 files:** add optional `outputFile = 'build/reports/...'` and command-line `-PtrivyOutput=...` to write unchanged Trivy table/JSON reports using native `--output`; add `-PtrivyFormat=table|json` to override the format.
- **Zero-configuration Windows/Eclipse output:** automatically adapt Unicode table borders to legible ASCII for console display without changing code pages, terminals or Eclipse settings. Preserve the complete Unicode report in files.
- **Trivy diagnostics:** route informational `INFO`/`DEBUG` messages to normal Gradle logging instead of red Eclipse STDERR while preserving WARN/ERROR and nonzero scan exit codes.
- **Version identification:** `trivy` and `trivyInstall` log their embedded plugin version, the actual resolved Trivy CLI version, Gradle version and Java runtime version.
- **Regression coverage:** Windows/Linux native table and JSON scans, UTF-8 file integrity, CVE comparisons, correct ASCII borders, normal INFO output, failure handling and testable configuration.
- Preserve the default `rootfs` JAR build/scan, explicit targets, exclusions, Configuration Cache and Isolated Projects compatibility.

## 0.1.3 — 2026-11-10

- Introduce a dedicated Gradle 9.9 Isolated Projects CI matrix covering Windows and Linux with JDK 17 and 25.
- Test the plugin in a multi-project consumer (two independent subprojects), checking both the original automatic JAR dependency and explicit scan targets, as well as Isolated Projects configuration cache reuse.
- Replace cross-project access to `rootProject.layout` with the immutable `project.rootDir`, eliminating an Isolated Projects configuration violation.
- Add real Trivy JAR scans in Isolated Projects mode to the Windows/Linux integration smoke workflow.
- Declare `isolatedProjects = true` in Gradle plugin metadata after successful isolated multi-project and real scan verification.
- Keep version 0.1.2 published artifacts and original scan defaults unchanged.

## 0.1.2 — 2026-11-10

- Default `trivy.version` to `latest`, resolving the latest stable official GitHub release when a download is needed.
- Preserve `preferInstalled = true`: use an existing Trivy executable from PATH first, without querying or downloading a release.
- Preserve the ability to pin `trivy.version` to a specific release and set `preferInstalled = false` to force cache/download resolution.
- Add a regression test for these defaults.
- Preserve the published scan default: `trivy rootfs <built bootJar/jar>`, with automatic `bootJar`/`jar` dependency when no target is specified.
- Add optional `trivy.target` to scan an existing file or directory (including `.`), with `-PtrivyTarget=...` CLI override; explicit targets do not implicitly build a JAR.
- Allow `trivy fs .` explicitly with `scanMode = 'fs'`, `target = '.'` (or `-PtrivyScanMode=fs -PtrivyTarget=.`).
- Include Windows/Linux integration and unit tests for the default built JAR and explicit project-directory scans.
- Add `trivy.skipDirs` list plus a `-PtrivySkipDirs=dir1,dir2` override for Trivy `--skip-dirs` flags.
- Automatically exclude plugin-managed Trivy executable caches contained within an explicit directory scan target, avoiding self-scans; leave the original default JAR scan unchanged.
- Add unit and Windows/Linux integration tests for directory exclusions, CLI precedence, glob patterns and cache exclusion.

## 0.1.1 — 2026-11-06

Gradle 9.9.0 compatibility update.

### Changed
- Explicitly annotated `TrivyTaskBase`, `TrivyInstallTask` and `TrivyScanTask` with `@DisableCachingByDefault` to pass stricter Gradle 9.9 plugin validation while retaining live vulnerability scans.
- Updated CI compatibility testing for Gradle 8.14.3, 9.1.0, and 9.9.0 on Windows and Linux, including JDK 25 coverage for Gradle 9.9.0.
- Updated CI install/scan and Plugin Portal publication workflow runtime to Gradle 9.9.0.
- Did not rewrite the previously published v0.1.0 GitHub tag; v0.1.1 is the intended first Portal publication.

## 0.1.0 — 2026-11-06

First stable source release.

### Features
- `trivy`: builds the `bootJar` (or `jar`) and scans the resulting JAR with Trivy.
- `trivyInstall`: locates Trivy or installs a verified executable without scanning.
- Automatic discovery of an existing Trivy binary in `PATH`, with an option to force a selected version.
- Official GitHub Releases downloads with SHA-256 verification and a shared Gradle user-home cache.
- Automatic fallback to `<project>/.gradle/trivy` for permission errors in the shared cache.
- Text-only report with vulnerability IDs, severity, package, installed version, title, and fixed version; compatible with the Eclipse console on Windows.
- Configurable scanning mode, severity, unfixed-vulnerability handling, and fail-on-vulnerability behavior.

### Compatibility and validation
- Validated with Gradle 9.1.0, Windows and Linux GitHub runners; `--configuration-cache` and `--warning-mode all`.
- End-to-end automated installation and JAR scan tests on Windows and Linux.
- Locally validated on Windows / Eclipse using Gradle 9.1.0 and JDK 25.
- Publication metadata for Gradle Plugin Portal is included; Portal publication remains a separate operation.

### Limitations
- Only one JAR is scanned per task; no automatic container image scanning or multi-project aggregation.
- SHA-256 checks file integrity against GitHub-hosted checksums; it is not independent artifact signature verification.
- A cached executable is marked verified at install time; cached bytes are not rehashed on every use.
