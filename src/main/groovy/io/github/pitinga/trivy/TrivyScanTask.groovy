package io.github.pitinga.trivy

import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.work.DisableCachingByDefault

import java.nio.file.Files

@DisableCachingByDefault(because = 'Vulnerability results depend on continuously updated external databases')
abstract class TrivyScanTask extends TrivyTaskBase {
    // Optional only for explicit target scans; by default this is bootJar/jar.
    @Optional
    @InputFile
    @PathSensitive(PathSensitivity.NONE)
    abstract RegularFileProperty getArtifactFile()

    @Internal
    abstract DirectoryProperty getWorkingDirectory()

    @Input
    abstract Property<String> getScanMode()

    @Input
    abstract Property<String> getScanTarget()

    @Input
    abstract ListProperty<String> getSkipDirs()

    // Always-executed task: avoid exposing credential-bearing native arguments as Gradle inputs.
    @Internal
    abstract ListProperty<String> getNativeFlags()
    @Input
    abstract ListProperty<String> getExtraArguments()
    @Input
    abstract ListProperty<String> getLocalInputs()
    @Input
    abstract Property<Boolean> getTargetless()
    @Input
    abstract Property<Boolean> getImplicitArtifact()
    @Input
    abstract Property<Boolean> getPortableConsoleAllowed()

    @Input
    abstract Property<String> getReportFormat()

    @Input
    abstract Property<String> getReportOutputFile()

    /**
     * Directory scans may include a locally cached Trivy binary, which is not part
     * of the application being scanned. Skip only caches physically inside the
     * requested directory, and keep user-configured glob expressions unchanged.
     * A normal single-JAR scan does not gain any implicit exclusions.
     */
    static List<String> effectiveSkipDirs(File target, File rootProjectDir,
                                           File gradleHomeDir, List<String> configured) {
        LinkedHashSet<String> excludes = new LinkedHashSet<>()
        (configured ?: []).each { String value ->
            if (value?.trim()) excludes.add(value.trim())
        }
        if (target.isDirectory()) {
            def targetRoot = target.canonicalFile.toPath()
            List<File> caches = [
                new File(rootProjectDir, '.gradle/trivy'),
                new File(gradleHomeDir, 'trivy')
            ]
            caches.each { File cache ->
                if (cache.isDirectory()) {
                    def cachePath = cache.canonicalFile.toPath()
                    if (cachePath.startsWith(targetRoot)) {
                        String relative = targetRoot.relativize(cachePath).toString().replace('\\', '/')
                        String path = './' + relative
                        if (!excludes.contains(relative) && !excludes.contains(path)) {
                            excludes.add(path)
                        }
                    }
                }
            }
        }
        new ArrayList<String>(excludes)
    }

    static boolean sameFile(File first, File second) {
        if (first.canonicalFile == second.canonicalFile) return true
        if (first.exists() && second.exists()) return Files.isSameFile(first.toPath(), second.toPath())
        false
    }
    static File resolveFile(File base, String name) {
        File f = new File(name)
        f.isAbsolute() ? f : new File(base, name)
    }
    @TaskAction
    void scan() {
        String mode = scanMode.get()
        String requestedTarget = scanTarget.get()
        File baseDir = workingDirectory.get().asFile
        boolean defaultArtifact = implicitArtifact.get()
        if (defaultArtifact) {
            File archive = artifactFile.orNull?.asFile
            if (archive == null) throw new GradleException('No bootJar/jar task found. Apply Java or configure trivy.target.')
            requestedTarget = archive.absolutePath
        }
        boolean local = mode in ['fs','filesystem','rootfs','config']
        File targetFile = requestedTarget ? resolveFile(baseDir, requestedTarget) : null
        if (local && targetFile != null && !targetless.get()) {
            if (!targetFile.exists() || (!targetFile.isFile() && !targetFile.isDirectory()))
                throw new GradleException('Trivy scan target does not exist or is not a regular file/directory: ' + targetFile)
            if (mode in ['fs','filesystem'] && targetFile.isFile() && targetFile.name.toLowerCase(Locale.ROOT).endsWith('.jar'))
                logger.warn('Trivy fs may not detect compiled JAR vulnerabilities. Use rootfs for a packaged JAR.')
        }
        String chosenFormat = reportFormat.get()
        File userReport = TrivyReportOutput.destination(baseDir, reportOutputFile.get())
        List<String> positional = (requestedTarget ? [requestedTarget] : []) + extraArguments.get()
        if (userReport != null) {
            (positional + localInputs.get()).findAll { it }.each { name ->
                if (sameFile(userReport, resolveFile(baseDir, name)))
                    throw new GradleException('Trivy output must not overwrite an input: ' + userReport.absolutePath)
            }
            ensureParentDirectory(userReport)
        }
        File executable = resolveExecutable()
        logVersionHeader(executable)
        List<String> arguments = TrivyArguments.words(mode) + nativeFlags.get()
        List<String> excluded = local && targetFile != null && !targetless.get() ?
            effectiveSkipDirs(targetFile, rootDirectory.get().asFile, gradleHomeDirectory.get().asFile, skipDirs.get()) : skipDirs.get()
        excluded.each { pattern -> arguments.add('--skip-dirs=' + pattern) }
        if (excluded) logger.lifecycle('Skipping Trivy directories: ' + excluded.join(', '))
        if (requestedTarget) logger.lifecycle((defaultArtifact ? 'Scanning artifact with Trivy: ' :
            'Scanning target with Trivy (' + mode + '): ') + (local ? targetFile.absolutePath : requestedTarget))
        logger.lifecycle('Report format: ' + chosenFormat + (userReport == null ? ' (console)' : ' | ' + userReport.absolutePath))
        boolean windows = System.getProperty('os.name', '').toLowerCase(Locale.ROOT).contains('win')
        boolean portable = windows && portableConsoleAllowed.get() && local && !targetless.get() &&
            !System.getenv('TRIVY_OUTPUT') && !System.getenv('TRIVY_FORMAT') && !System.getenv('TRIVY_CONFIG') &&
            !new File(baseDir, 'trivy.yaml').exists() && !new File(baseDir, 'trivy.yml').exists() &&
            chosenFormat in ['table','json']
        File temporary = portable ? Files.createTempFile('gradle-trivy-report-', chosenFormat == 'json' ? '.json' : '.txt').toFile() : null
        List before = userReport?.isFile() ? [userReport.length(), Files.getLastModifiedTime(userReport.toPath())] : null
        try {
            if (temporary != null) arguments.add('--output=' + temporary.absolutePath)
            if (positional) arguments.addAll(['--'] + positional)
            int exitCode = executeTrivy(executable, arguments, baseDir)
            if (temporary?.isFile()) {
                Files.newBufferedReader(temporary.toPath(), java.nio.charset.StandardCharsets.UTF_8).withCloseable { reader ->
                    String line
                    while ((line = reader.readLine()) != null) logger.lifecycle(TrivyReportOutput.portableConsole(chosenFormat, line))
                }
            }
            if (userReport?.isFile() && [userReport.length(), Files.getLastModifiedTime(userReport.toPath())] != before)
                logger.lifecycle('Report saved: ' + userReport.absolutePath)
            else if (userReport != null) logger.warn('Report not created or updated: ' + userReport.absolutePath)
            if (exitCode != 0) throw new GradleException('Trivy exited with code ' + exitCode)
        } finally {
            if (temporary != null) Files.deleteIfExists(temporary.toPath())
        }
    }

    /**
     * Trivy writes INFO diagnostics to the process stderr stream. Passing the
     * stream straight through to Gradle paints these normal lines red in Eclipse.
     * Capture the diagnostics, decode UTF-8 and relay each line with its actual
     * severity. WARN/ERROR and unrecognized stderr are never hidden.
     *
     * This is called inside @TaskAction and does not access Project. The
     * process exit code remains authoritative, even when only INFO was logged.
     */
    private int executeTrivy(File executable, List<String> arguments, File directory) {
        ByteArrayOutputStream diagnosticBytes = new ByteArrayOutputStream()
        def result = execOperations.exec { spec ->
            spec.executable = executable.absolutePath
            spec.args(arguments)
            spec.workingDir = directory
            spec.errorOutput = diagnosticBytes
            spec.ignoreExitValue = true
        }
        TrivyReportOutput.fromUtf8(diagnosticBytes.toByteArray()).eachLine { line ->
            if (!line.trim()) return
            switch (TrivyReportOutput.diagnosticLevel(line)) {
                case 'INFO':
                    logger.lifecycle(line)
                    break
                case 'WARN':
                    logger.warn(line)
                    break
                default:
                    logger.error(line)
                    break
            }
        }
        return result.exitValue
    }

    private static void ensureParentDirectory(File file) {
        File parent = file.absoluteFile.parentFile
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new GradleException('Could not create Trivy output directory: ' + parent.absolutePath)
        }
    }
}
