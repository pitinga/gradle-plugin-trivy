# Project Context: Gradle Trivy Plugin

## Purpose and boundaries

This MIT-licensed Gradle plugin (io.github.pitinga.trivy) integrates official Trivy releases into Gradle builds. It exposes install and scan tasks and a DSL for native CLI options; it is not a scanner or a vulnerability database. The Azure Pipelines Trivy extension and Gradle Grype plugin are separate projects. README.md documents native flag mappings, defaults and examples.

## Architecture and source map

- build.gradle and settings.gradle define the Groovy Gradle plugin, Java 17 toolchain, TestKit/JUnit tests, plugin marker, embedded version resource and publication metadata. The supported Gradle/JDK combinations are recorded in CI.
- src/main/groovy/io/github/pitinga/trivy/TrivyPlugin.groovy registers the extension and tasks. TrivyExtension.groovy defines configuration; TrivyTaskBase.groovy shares task behavior. TrivyArguments.groovy maps DSL and command-line properties to native arguments.
- TrivyInstallTask.groovy and TrivyInstaller.groovy resolve, download, verify, cache and expose the executable. TrivyScanTask.groovy handles target selection, implicit build dependencies and scanner execution. TrivyReportOutput.groovy handles console and report output.
- src/main/resources/io/github/pitinga/trivy/contract.json records the native contract and plugin.properties embeds the artifact version. src/test/groovy/io/github/pitinga/trivy contains installer, plugin/TestKit, parameter contract and report-output tests.
- .github/workflows/gradle.yml, isolated-projects.yml, output-lab.yml and trivy-smoke.yml exercise compatibility and real scanner behavior. release.yml and publish-plugin.yml separate GitHub Release from Plugin Portal publication. Consult tools/check-documentation.py and tools/check-english.py.

## Deliberate design decisions

- Preserve the plugin ID, task names, public property types and documented native semantics. Convert kebab-case flags to camelCase; distinguish the executable selector trivyVersion from native version. Native flags are optional; omission preserves CLI defaults except the implicit built-JAR vulnerability-only scan. Explicit false and zero remain explicit.
- Default rootfs without target builds bootJar or jar and scans the artifact. Filesystem scanning without target scans the project directory; explicit targets do not trigger implicit packaging. Native commands, positional arguments and future options remain possible.
- Verify downloads and cached executables. Protect concurrent installation, output paths, credentials and native exit semantics. Preserve native reports; portable Windows console behavior must not override configured output.
- Respect Gradle lazy configuration, task dependencies and configuration-cache/isolated-project expectations where supported. Verify actual support in code and CI rather than assuming it.
- Keep GitHub Release and Gradle Plugin Portal publication independent. Do not increment plugin versions for CI-only changes. Preserve English-only authored text.

## Review priorities

Evaluate DSL/CLI parity, precedence and argument boundaries, lazy Providers and task graph behavior, configuration cache and isolated projects, Gradle/JDK compatibility, automatic JAR selection, platform support, installation and archive security, concurrency, cache verification, native output/exit behavior, sensitive values, test fidelity, publication and reproducibility. Identify opportunities for simpler code and better negative/TestKit coverage without breaking native semantics.

## How to interpret evidence

Read the current source, manifests, tests, README.md, AGENTS.md, CONTRIBUTING.md and workflow definitions. This file describes intended architecture, not proof of correctness. Verify actual versions and commands in their source files. Identify contradictions and disclose areas not inspected. Static inspection cannot establish live service behavior or successful test execution. The manual AI Project Review writes only docs/ai-reviews/latest.md; it is not a release or implementation gate.
