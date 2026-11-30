# Publishing Gradle Trivy Plugin — v0.1.5

The GitHub release and Gradle Plugin Portal are independent. The release workflow validates Gradle tests and publication metadata locally, creates an annotated immutable tag and publishes the GitHub release. It runs only on main when RELEASE_READY.md changes or on manual dispatch. The separate publish-plugin workflow uses the immutable tag and requires an explicit manual publish operation. Do not reuse or move existing tags. No Portal upload occurs during the GitHub release.

Check all PR workflows (Gradle matrix, real Trivy contract and smoke, native report lab, Isolated Projects) before merging. Verify [GitHub releases](https://github.com/pitinga/gradle-plugin-trivy/releases) afterward. Use encrypted Gradle Portal credentials only in the separate manual workflow.
