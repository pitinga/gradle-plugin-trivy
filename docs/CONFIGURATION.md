# Gradle Trivy Plugin

Plugin ID: io.github.pitinga.trivy. Native CLI contract baseline: Trivy 0.76.2, 131 documented flags. The DSL uses camelCase from kebab-case flags. `trivyVersion` selects the installed binary; `version` maps to the CLI flag. Native properties are optional. Omission preserves Trivy environment and configuration defaults except the implicit built-JAR scan, which defaults to vulnerability-only. Explicit false and zero are forwarded. No severity filter is forced. Default command rootfs builds bootJar or jar if target is omitted; fs with no target scans the project directory without building a JAR. Explicit targets never trigger automatic packaging. Use command for any native subcommand, arguments for positional values, options for future flags. Reports are native; Windows portable table/JSON console applies only when configuration does not select another output. Cached binaries are rehashed. Use TRIVY_* environment variables for secrets.

```groovy
plugins {
    id 'java'
    id 'io.github.pitinga.trivy' version '0.1.5'
}
trivy {
    trivyVersion = 'latest'
    command = 'fs'
    target = '.'
    scanners = ['vuln', 'secret']
    severity = ['HIGH','CRITICAL']
    format = 'json'
    output = 'build/reports/trivy.json'
    exitCode = 1
    skipDirs = ['build/tmp']
}
```

Run gradle trivy or gradle trivyInstall. Use -PtrivyCommand=fs, -PtrivyTarget=., -PtrivyFormat=json, -PtrivyOutput=build/report.json, -PtrivySkipDirs=build/tmp for invocation overrides. Removed old DSL: scanMode -> command; outputFile -> output; failOnVulnerability -> exitCode; version (installer) -> trivyVersion. Legacy aliases intentionally not retained.

## Native properties

| Property | Flag | Type |
|---|---|---|
| all | --all | bool |
| ansibleExtraVars | --ansible-extra-vars | strings |
| ansibleInventory | --ansible-inventory | strings |
| ansiblePlaybook | --ansible-playbook | strings |
| awsRegion | --aws-region | string |
| branch | --branch | string |
| burst | --burst | int |
| cacert | --cacert | string |
| cacheBackend | --cache-backend | string |
| cacheDir | --cache-dir | string |
| cacheTtl | --cache-ttl | duration |
| cfParams | --cf-params | strings |
| checkNamespaces | --check-namespaces | strings |
| checksBundle | --checks-bundle | bool |
| checksBundleRepository | --checks-bundle-repository | string |
| commit | --commit | string |
| compliance | --compliance | string |
| config | --config | string |
| configCheck | --config-check | strings |
| configData | --config-data | strings |
| configFileSchemas | --config-file-schemas | strings |
| customHeaders | --custom-headers | strings |
| dbRepository | --db-repository | strings |
| debug | --debug | bool |
| dependencyTree | --dependency-tree | bool |
| detectionPriority | --detection-priority | string |
| disableNodeCollector | --disable-node-collector | bool |
| disableTelemetry | --disable-telemetry | bool |
| distro | --distro | string |
| dockerHost | --docker-host | string |
| downloadDbOnly | --download-db-only | bool |
| downloadJavaDbOnly | --download-java-db-only | bool |
| enableModules | --enable-modules | strings |
| excludeKinds | --exclude-kinds | strings |
| excludeNamespaces | --exclude-namespaces | strings |
| excludeNodes | --exclude-nodes | strings |
| excludeOwned | --exclude-owned | bool |
| exitCode | --exit-code | int |
| exitOnEol | --exit-on-eol | int |
| filePatterns | --file-patterns | strings |
| format | --format | string |
| generateDefaultConfig | --generate-default-config | bool |
| helmApiVersions | --helm-api-versions | strings |
| helmKubeVersion | --helm-kube-version | string |
| helmSet | --helm-set | strings |
| helmSetFile | --helm-set-file | strings |
| helmSetString | --helm-set-string | strings |
| helmValues | --helm-values | strings |
| help | --help | bool |
| ignorePolicy | --ignore-policy | string |
| ignoreStatus | --ignore-status | strings |
| ignoreUnfixed | --ignore-unfixed | bool |
| ignoredLicenses | --ignored-licenses | strings |
| ignorefile | --ignorefile | string |
| imageConfigScanners | --image-config-scanners | strings |
| imageSrc | --image-src | strings |
| includeDeprecatedChecks | --include-deprecated-checks | bool |
| includeDevDeps | --include-dev-deps | bool |
| includeKinds | --include-kinds | strings |
| includeNamespaces | --include-namespaces | strings |
| includeNonFailures | --include-non-failures | bool |
| input | --input | string |
| insecure | --insecure | bool |
| javaDb | --java-db | bool |
| javaDbRepository | --java-db-repository | strings |
| k8sVersion | --k8s-version | string |
| kubeconfig | --kubeconfig | string |
| licenseConfidenceLevel | --license-confidence-level | float |
| licenseFull | --license-full | bool |
| listAllPkgs | --list-all-pkgs | bool |
| listen | --listen | string |
| maxImageSize | --max-image-size | string |
| misconfigScanners | --misconfig-scanners | strings |
| moduleDir | --module-dir | string |
| noProgress | --no-progress | bool |
| nodeCollectorImageref | --node-collector-imageref | string |
| nodeCollectorNamespace | --node-collector-namespace | string |
| offlineScan | --offline-scan | bool |
| output | --output | string |
| outputPluginArg | --output-plugin-arg | string |
| parallel | --parallel | int |
| password | --password | strings |
| passwordStdin | --password-stdin | bool |
| pkgRelationships | --pkg-relationships | strings |
| pkgTypes | --pkg-types | strings |
| platform | --platform | string |
| podmanHost | --podman-host | string |
| qps | --qps | float |
| quiet | --quiet | bool |
| rawConfigScanners | --raw-config-scanners | strings |
| redisCa | --redis-ca | string |
| redisCert | --redis-cert | string |
| redisKey | --redis-key | string |
| redisTls | --redis-tls | bool |
| registryToken | --registry-token | string |
| regoErrorLimit | --rego-error-limit | int |
| rekorUrl | --rekor-url | string |
| removedPkgs | --removed-pkgs | bool |
| renderCause | --render-cause | strings |
| report | --report | string |
| sbomSources | --sbom-sources | strings |
| scanCache | --scan-cache | bool |
| scanners | --scanners | strings |
| secretConfig | --secret-config | string |
| server | --server | string |
| severity | --severity | strings |
| showSuppressed | --show-suppressed | bool |
| skipCheckUpdate | --skip-check-update | bool |
| skipDbUpdate | --skip-db-update | bool |
| skipDirs | --skip-dirs | strings |
| skipFiles | --skip-files | strings |
| skipImages | --skip-images | bool |
| skipJavaDbUpdate | --skip-java-db-update | bool |
| skipVersionCheck | --skip-version-check | bool |
| skipVexRepoUpdate | --skip-vex-repo-update | bool |
| tableMode | --table-mode | strings |
| tag | --tag | string |
| template | --template | string |
| tfExcludeDownloadedModules | --tf-exclude-downloaded-modules | bool |
| tfVars | --tf-vars | strings |
| timeout | --timeout | duration |
| token | --token | string |
| tokenHeader | --token-header | string |
| tolerations | --tolerations | strings |
| traceRego | --trace-rego | bool |
| username | --username | strings |
| version | --version | bool |
| vex | --vex | strings |
| vexRepo | --vex-repo | bool |
| vulnDb | --vuln-db | bool |
| vulnSeveritySource | --vuln-severity-source | strings |
