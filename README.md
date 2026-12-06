# Gradle Trivy Plugin

Plugin ID: io.github.pitinga.trivy. Native CLI contract baseline: Trivy 0.76.2, 131 documented flags. The DSL uses camelCase from kebab-case flags. `trivyVersion` selects the installed binary; `version` maps to the CLI flag. Native properties are optional. Omission preserves Trivy environment and configuration defaults except the implicit built-JAR scan, which defaults to vulnerability-only. Explicit false and zero are forwarded. No severity filter is forced. Default command rootfs builds bootJar or jar if target is omitted; fs with no target scans the project directory without building a JAR. Explicit targets never trigger automatic packaging. Use command for any native subcommand, arguments for positional values, options for future flags. Reports are native; Windows portable table/JSON console applies only when configuration does not select another output. Cached binaries are rehashed. Use TRIVY_* environment variables for secrets.

```groovy
plugins {
    id 'java'
    id 'io.github.pitinga.trivy' version '0.1.6'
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

## Plugin properties and defaults

| Property | Type | Default | Behavior |
|---|---|---|---|
| trivyVersion | String | `latest` | Requested installed version; pin for reproducible scans. |
| autoInstall | boolean | `true` | Allow verified download when required. |
| preferInstalled | boolean | `true` | Prefer an existing executable on PATH; a pinned version must match its reported CLI version, otherwise use the managed cache/download. With `latest`, retain PATH precedence. |
| command | Object | `rootfs` | Native command or command tokens. |
| target | String | `''` | Implicit target depends on command; rootfs builds/scans JAR, fs scans project directory. |
| arguments | List | `[]` | Additional positional arguments. |
| options | Map | `[:]` | Additional native options. |

Native properties below default to unset (null), preserving native configuration and environment. The implicit built-JAR scan sets scanners to vulnerability-only when not otherwise specified by the plugin. Explicit false and zero are forwarded.

## Native properties

| Property | Flag | Type | Plugin default |
|---|---|---|---|
| all | --all | bool | unset |
| ansibleExtraVars | --ansible-extra-vars | strings | unset |
| ansibleInventory | --ansible-inventory | strings | unset |
| ansiblePlaybook | --ansible-playbook | strings | unset |
| awsRegion | --aws-region | string | unset |
| branch | --branch | string | unset |
| burst | --burst | int | unset |
| cacert | --cacert | string | unset |
| cacheBackend | --cache-backend | string | unset |
| cacheDir | --cache-dir | string | unset |
| cacheTtl | --cache-ttl | duration | unset |
| cfParams | --cf-params | strings | unset |
| checkNamespaces | --check-namespaces | strings | unset |
| checksBundle | --checks-bundle | bool | unset |
| checksBundleRepository | --checks-bundle-repository | string | unset |
| commit | --commit | string | unset |
| compliance | --compliance | string | unset |
| config | --config | string | unset |
| configCheck | --config-check | strings | unset |
| configData | --config-data | strings | unset |
| configFileSchemas | --config-file-schemas | strings | unset |
| customHeaders | --custom-headers | strings | unset |
| dbRepository | --db-repository | strings | unset |
| debug | --debug | bool | unset |
| dependencyTree | --dependency-tree | bool | unset |
| detectionPriority | --detection-priority | string | unset |
| disableNodeCollector | --disable-node-collector | bool | unset |
| disableTelemetry | --disable-telemetry | bool | unset |
| distro | --distro | string | unset |
| dockerHost | --docker-host | string | unset |
| downloadDbOnly | --download-db-only | bool | unset |
| downloadJavaDbOnly | --download-java-db-only | bool | unset |
| enableModules | --enable-modules | strings | unset |
| excludeKinds | --exclude-kinds | strings | unset |
| excludeNamespaces | --exclude-namespaces | strings | unset |
| excludeNodes | --exclude-nodes | strings | unset |
| excludeOwned | --exclude-owned | bool | unset |
| exitCode | --exit-code | int | unset |
| exitOnEol | --exit-on-eol | int | unset |
| filePatterns | --file-patterns | strings | unset |
| format | --format | string | unset |
| generateDefaultConfig | --generate-default-config | bool | unset |
| helmApiVersions | --helm-api-versions | strings | unset |
| helmKubeVersion | --helm-kube-version | string | unset |
| helmSet | --helm-set | strings | unset |
| helmSetFile | --helm-set-file | strings | unset |
| helmSetString | --helm-set-string | strings | unset |
| helmValues | --helm-values | strings | unset |
| help | --help | bool | unset |
| ignorePolicy | --ignore-policy | string | unset |
| ignoreStatus | --ignore-status | strings | unset |
| ignoreUnfixed | --ignore-unfixed | bool | unset |
| ignoredLicenses | --ignored-licenses | strings | unset |
| ignorefile | --ignorefile | string | unset |
| imageConfigScanners | --image-config-scanners | strings | unset |
| imageSrc | --image-src | strings | unset |
| includeDeprecatedChecks | --include-deprecated-checks | bool | unset |
| includeDevDeps | --include-dev-deps | bool | unset |
| includeKinds | --include-kinds | strings | unset |
| includeNamespaces | --include-namespaces | strings | unset |
| includeNonFailures | --include-non-failures | bool | unset |
| input | --input | string | unset |
| insecure | --insecure | bool | unset |
| javaDb | --java-db | bool | unset |
| javaDbRepository | --java-db-repository | strings | unset |
| k8sVersion | --k8s-version | string | unset |
| kubeconfig | --kubeconfig | string | unset |
| licenseConfidenceLevel | --license-confidence-level | float | unset |
| licenseFull | --license-full | bool | unset |
| listAllPkgs | --list-all-pkgs | bool | unset |
| listen | --listen | string | unset |
| maxImageSize | --max-image-size | string | unset |
| misconfigScanners | --misconfig-scanners | strings | unset |
| moduleDir | --module-dir | string | unset |
| noProgress | --no-progress | bool | unset |
| nodeCollectorImageref | --node-collector-imageref | string | unset |
| nodeCollectorNamespace | --node-collector-namespace | string | unset |
| offlineScan | --offline-scan | bool | unset |
| output | --output | string | unset |
| outputPluginArg | --output-plugin-arg | string | unset |
| parallel | --parallel | int | unset |
| password | --password | strings | unset |
| passwordStdin | --password-stdin | bool | unset |
| pkgRelationships | --pkg-relationships | strings | unset |
| pkgTypes | --pkg-types | strings | unset |
| platform | --platform | string | unset |
| podmanHost | --podman-host | string | unset |
| qps | --qps | float | unset |
| quiet | --quiet | bool | unset |
| rawConfigScanners | --raw-config-scanners | strings | unset |
| redisCa | --redis-ca | string | unset |
| redisCert | --redis-cert | string | unset |
| redisKey | --redis-key | string | unset |
| redisTls | --redis-tls | bool | unset |
| registryToken | --registry-token | string | unset |
| regoErrorLimit | --rego-error-limit | int | unset |
| rekorUrl | --rekor-url | string | unset |
| removedPkgs | --removed-pkgs | bool | unset |
| renderCause | --render-cause | strings | unset |
| report | --report | string | unset |
| sbomSources | --sbom-sources | strings | unset |
| scanCache | --scan-cache | bool | unset |
| scanners | --scanners | strings | unset |
| secretConfig | --secret-config | string | unset |
| server | --server | string | unset |
| severity | --severity | strings | unset |
| showSuppressed | --show-suppressed | bool | unset |
| skipCheckUpdate | --skip-check-update | bool | unset |
| skipDbUpdate | --skip-db-update | bool | unset |
| skipDirs | --skip-dirs | strings | unset |
| skipFiles | --skip-files | strings | unset |
| skipImages | --skip-images | bool | unset |
| skipJavaDbUpdate | --skip-java-db-update | bool | unset |
| skipVersionCheck | --skip-version-check | bool | unset |
| skipVexRepoUpdate | --skip-vex-repo-update | bool | unset |
| tableMode | --table-mode | strings | unset |
| tag | --tag | string | unset |
| template | --template | string | unset |
| tfExcludeDownloadedModules | --tf-exclude-downloaded-modules | bool | unset |
| tfVars | --tf-vars | strings | unset |
| timeout | --timeout | duration | unset |
| token | --token | string | unset |
| tokenHeader | --token-header | string | unset |
| tolerations | --tolerations | strings | unset |
| traceRego | --trace-rego | bool | unset |
| username | --username | strings | unset |
| version | --version | bool | unset |
| vex | --vex | strings | unset |
| vexRepo | --vex-repo | bool | unset |
| vulnDb | --vuln-db | bool | unset |
| vulnSeveritySource | --vuln-severity-source | strings | unset |

### Credential handling

Prefer native Trivy environment variables such as `TRIVY_PASSWORD`, `TRIVY_REGISTRY_TOKEN` and `TRIVY_TOKEN`, injected by the CI secret manager at execution time. Do not expand them in the Gradle build script. The plugin inherits the process environment without adding these values to its task inputs or native command arguments. Existing DSL credential options remain supported without configuration cache, with a warning. When configuration cache is active (including Isolated Projects), explicit credential options fail before the plugin assigns the native arguments, even in configuration-cache warning mode. Use environment credentials instead. This is defense in depth, not a guarantee that arbitrary user build logic, Gradle diagnostics, native CLI arguments or Trivy logging cannot expose secrets. Avoid direct credentials and verbose logging on sensitive scans. Protect the configuration cache and its encryption key, and do not archive either when they may contain secrets.

Explicit `customHeaders` values are also treated as credential-bearing, because they may contain authorization headers. Use the native `TRIVY_CUSTOM_HEADERS` environment variable when appropriate. Gradle can retain a failed configuration record; this guard prevents assigning known credential flags to task state, not arbitrary serialization by user build logic. A repeated failed invocation must remain fail-closed. The regression tests check normal diagnostics, not decrypted Gradle cache internals.
