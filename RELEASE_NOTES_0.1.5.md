# Gradle Trivy Plugin v0.1.5

- Native CLI contract based on Trivy 0.76.2: 131 documented flags with camelCase mapping, generic commands, options and positional arguments.
- Default rootfs JAR scan builds bootJar/jar automatically; fs scans sources without building a JAR. Other native defaults are preserved, except the implicit JAR scan remains vulnerability-focused.
- Native report formats, dynamic banner, cache executable SHA-256 revalidation and protection of explicit input paths against output overwrite.
- Breaking DSL changes: scanMode -> command, outputFile -> output, failOnVulnerability -> exitCode, installer version -> trivyVersion. No legacy aliases.
- Configuration Cache and Isolated Projects remain covered by CI. GitHub release is independent from Portal publication.
