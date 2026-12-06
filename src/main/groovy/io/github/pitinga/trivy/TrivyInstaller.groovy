package io.github.pitinga.trivy

import groovy.json.JsonSlurper
import org.gradle.api.GradleException
import org.gradle.api.logging.Logger

import java.net.HttpURLConnection
import java.net.URI
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.file.AccessDeniedException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

/**
 * Downloads official Trivy release artifacts, verifies SHA-256 and caches the executable.
 * Mirrors the installation principles of the Azure DevOps TrivyInstaller task.
 */
class TrivyInstaller {
    private static final long MAX_ARCHIVE_BYTES = 1_073_741_824L
    private static final long MAX_TEXT_BYTES = 5_242_880L
    private static final String RELEASES = 'https://github.com/aquasecurity/trivy/releases/download/'
    private final File gradleHome
    private final File projectRoot
    private final Logger logger
    private final TrivyExtension config

    TrivyInstaller(File gradleHome, File projectRoot, Logger logger, TrivyExtension config) {
        this.gradleHome = gradleHome
        this.projectRoot = projectRoot
        this.logger = logger
        this.config = config
    }

    File resolve() {
        resolve(System.getenv('PATH') ?: '')
    }

    // Accept a search path for deterministic executable-selection tests.
    File resolve(String searchPath) {
        String requested = validateRequestedVersion(config.trivyVersion)
        if (config.preferInstalled) {
            File existing = onPath(searchPath)
            if (existing != null) {
                if (requested == 'latest' || matchesInstalledVersion(existing, requested)) {
                    logger.lifecycle('Using Trivy from PATH: ' + existing.absolutePath)
                    return existing
                }
                logger.warn('Trivy from PATH does not match requested version ' + requested + '; checking managed cache.')
            }
        }

        String version = resolveVersion(requested)
        String platform = platformId()
        List<Path> roots = [
            gradleHome.toPath().resolve('trivy'),
            projectRoot.toPath().resolve('.gradle').resolve('trivy')
        ]

        for (int i = 0; i < roots.size(); i++) {
            Path root = roots[i]
            try {
                return cachedOrDownload(root, version, platform).toFile()
            } catch (Exception ex) {
                if (i == 0 && permissionError(ex)) {
                    logger.warn('Shared Gradle Trivy cache is not writable; falling back to project .gradle/trivy: ' + ex.message)
                    continue
                }
                throw new GradleException('Unable to prepare Trivy in ' + root + ': ' + ex.message, ex)
            }
        }
        throw new GradleException('Unable to prepare Trivy.')
    }

    private Path cachedOrDownload(Path root, String version, String platform) {
        String binaryName = platform.startsWith('windows-') ? 'trivy.exe' : 'trivy'
        Path targetDir = root.resolve(version).resolve(platform)
        Path target = targetDir.resolve(binaryName)
        if (verified(targetDir, target)) {
            logger.lifecycle('Using cached Trivy ' + version + ': ' + target)
            return target
        }
        if (!config.autoInstall) {
            throw new GradleException('Trivy was not found in PATH or the cache, and autoInstall is disabled.')
        }

        Files.createDirectories(root)
        synchronized (TrivyInstaller.class) {
            Path lockPath = root.resolve('.install.lock')
            FileChannel channel = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE)
            try {
                FileLock lock = channel.lock()
                try {
                    if (verified(targetDir, target)) return target
                    return downloadInstall(root, version, platform, binaryName, targetDir)
                } finally {
                    lock.release()
                }
            } finally {
                channel.close()
            }
        }
    }

    private Path downloadInstall(Path root, String version, String platform, String binaryName, Path targetDir) {
        String asset = archiveName(version, platform)
        Path staging = Files.createTempDirectory(root, '.trivy-staging-')
        try {
            URI base = URI.create(RELEASES + 'v' + version + '/')
            String checksums = new String(fetch(base.resolve('trivy_' + version + '_checksums.txt'), MAX_TEXT_BYTES), StandardCharsets.UTF_8)
            String expected = checksumFor(checksums, asset)
            Path archive = staging.resolve(asset)
            logger.lifecycle('Downloading Trivy ' + version + ' (' + platform + ') from official GitHub Releases')
            Files.newOutputStream(archive, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).withCloseable { output ->
                fetchTo(base.resolve(asset), MAX_ARCHIVE_BYTES, output)
            }
            String actual = hexSha256(archive)
            if (!actual.equalsIgnoreCase(expected)) {
                throw new GradleException('Trivy archive SHA-256 mismatch for ' + asset + '. Installation aborted.')
            }

            Path extracted = staging.resolve('extracted')
            Files.createDirectories(extracted)
            extractBinary(archive, extracted, binaryName, platform)
            Path bin = extracted.resolve(binaryName)
            if (!Files.isRegularFile(bin, LinkOption.NOFOLLOW_LINKS)) {
                throw new GradleException('Expected Trivy executable was not present in the verified archive.')
            }
            if (!platform.startsWith('windows-') && !bin.toFile().setExecutable(true, false)) {
                throw new GradleException('Unable to mark the Trivy binary executable: ' + bin)
            }
            Files.writeString(extracted.resolve('.verified'), hexSha256(bin) + System.lineSeparator(), StandardCharsets.UTF_8)

            Files.createDirectories(targetDir.parent)
            if (Files.exists(targetDir)) deleteTree(targetDir) // remove an incomplete prior installation
            try {
                Files.move(extracted, targetDir, StandardCopyOption.ATOMIC_MOVE)
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(extracted, targetDir)
            }
            logger.lifecycle('Trivy ' + version + ' installed and SHA-256 verified: ' + targetDir)
            return targetDir.resolve(binaryName)
        } finally {
            deleteTree(staging)
        }
    }

    static boolean verified(Path targetDir, Path binary) {
        Path marker = targetDir.resolve('.verified')
        if (!Files.isRegularFile(binary, LinkOption.NOFOLLOW_LINKS) || !Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS)) return false
        String expected = Files.readString(marker, StandardCharsets.UTF_8).trim()
        (expected ==~ /[a-f0-9]{64}/) && hexSha256(binary) == expected
    }

    private static void extractBinary(Path archive, Path destination, String binaryName, String platform) {
        if (platform.startsWith('windows-')) {
            extractZipBinary(archive, destination, binaryName)
        } else {
            extractTarBinary(archive, destination, binaryName)
        }
    }


    // Inspect only the requested member and stream its bytes rather than letting tar
    // create files. Both the listing and extraction have process deadlines.
    static void extractTarBinary(Path archive, Path destination, String binaryName, long maxBytes = MAX_ARCHIVE_BYTES) {
        def listingBuilder = new ProcessBuilder('tar', '-tvzf', archive.toString(), binaryName)
        listingBuilder.environment().put('LC_ALL', 'C')
        String listing = runProcess(listingBuilder, 120_000L, 'listing Trivy archive', destination.parent)
        def entries = listing.readLines().findAll { it.trim() }
        if (entries.size() != 1 || !entries[0].startsWith('-') || !entries[0].endsWith(' ' + binaryName)) {
            throw new GradleException('Expected exactly one regular Trivy executable in TAR archive.')
        }
        Path output = destination.resolve(binaryName)
        boolean created = false
        Process process = null
        Thread drain = null
        def failure = new java.util.concurrent.atomic.AtomicReference<Exception>()
        try {
            // Never overwrite an existing destination, even if extraction fails.
            def stream = Files.newOutputStream(output, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
            created = true
            try {
                process = new ProcessBuilder('tar', '-xOzf', archive.toString(), binaryName)
                    .redirectError(ProcessBuilder.Redirect.DISCARD).start()
                Process child = process
                drain = new Thread({
                    try {
                        child.inputStream.withCloseable { input -> copyBounded(input, stream, maxBytes) }
                    } catch (Exception error) {
                        failure.set(error)
                        child.descendants().forEach { descendant -> descendant.destroyForcibly() }
                        child.destroyForcibly()
                    }
                } as Runnable, 'trivy-tar-output')
                drain.daemon = true
                drain.start()
                if (!child.waitFor(120_000L, TimeUnit.MILLISECONDS)) {
                    throw new GradleException('Timed out extracting Trivy TAR archive.')
                }
                drain.join(2000L)
                if (drain.isAlive()) throw new GradleException('Timed out reading Trivy TAR executable.')
                if (failure.get() != null) throw new GradleException('Unable to extract bounded Trivy TAR executable.', failure.get())
                if (child.exitValue() != 0 || Files.size(output) == 0L) {
                    throw new GradleException('Invalid or empty Trivy TAR executable.')
                }
            } finally {
                if (process != null && process.isAlive()) {
                    process.descendants().forEach { child -> child.destroyForcibly() }
                    process.destroyForcibly()
                }
                stream.close()
            }
        } catch (Exception error) {
            if (created) {
                try { Files.deleteIfExists(output) } catch (Exception cleanup) { error.addSuppressed(cleanup) }
            }
            if (error instanceof InterruptedException) Thread.currentThread().interrupt()
            throw error
        }
    }

    // Read the central directory without decompressing unrelated ZIP entries.
    // Limit the executable's declared and actual uncompressed size.
    static void extractZipBinary(Path archive, Path destination, String binaryName, long maxBytes = MAX_ARCHIVE_BYTES) {
        new ZipFile(archive.toFile()).withCloseable { zip ->
            def matches = Collections.list(zip.entries()).findAll { it.name == binaryName && !it.directory }
            if (matches.size() != 1) throw new GradleException('Expected exactly one Trivy executable in ZIP archive.')
            def entry = matches[0]
            if (entry.size < 0 || entry.size > maxBytes) throw new GradleException('Trivy executable exceeds allowed extracted size.')
            Path output = destination.resolve(binaryName)
            boolean created = false
            try {
                Files.newOutputStream(output, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).withCloseable { stream ->
                    created = true
                    zip.getInputStream(entry).withCloseable { input ->
                        copyBounded(input, stream, maxBytes, entry.size)
                    }
                }
            } catch (Exception failure) {
                if (created) {
                    try { Files.deleteIfExists(output) } catch (Exception cleanup) { failure.addSuppressed(cleanup) }
                }
                throw failure
            }
        }
    }

    // Drain diagnostics concurrently with the deadline and keep only the first 64 KiB.
    // No temporary output file can remain locked after forced termination on Windows.
    static String runProcess(ProcessBuilder builder, long timeoutMillis, String operation, Path temporaryDirectory) {
        Process process = builder.redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.PIPE).start()
        ByteArrayOutputStream output = new ByteArrayOutputStream()
        def failure = new java.util.concurrent.atomic.AtomicReference<IOException>()
        Thread drain = new Thread({
            try {
                process.inputStream.withCloseable { input ->
                    byte[] buffer = new byte[8192]
                    int count
                    while ((count = input.read(buffer)) != -1) {
                        int retained = Math.min(count, 64 * 1024 - output.size())
                        if (retained > 0) output.write(buffer, 0, retained)
                    }
                }
            } catch (IOException error) {
                failure.set(error)
            }
        } as Runnable, 'trivy-process-output')
        drain.daemon = true
        drain.start()
        try {
            if (!process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)) {
                process.descendants().forEach { child -> child.destroyForcibly() }
                process.destroyForcibly()
                if (!process.waitFor(5, TimeUnit.SECONDS)) {
                    throw new GradleException('Unable to terminate process after timeout: ' + operation)
                }
                throw new GradleException('Timed out ' + operation + '.')
            }
            drain.join(2000L)
            if (drain.isAlive()) throw new GradleException('Timed out collecting process diagnostics: ' + operation)
            if (failure.get() != null) throw new GradleException('Unable to read process diagnostics: ' + operation, failure.get())
            String details = output.toString(StandardCharsets.UTF_8)
            if (process.exitValue() != 0) {
                throw new GradleException('Process failed while ' + operation + ': ' + details.trim())
            }
            return details
        } catch (InterruptedException interrupted) {
            if (process.isAlive()) {
                process.descendants().forEach { child -> child.destroyForcibly() }
                process.destroyForcibly()
            }
            Thread.currentThread().interrupt()
            throw new GradleException('Interrupted while ' + operation + '.', interrupted)
        } finally {
            if (process.isAlive()) process.destroyForcibly()
        }
    }

    static long copyBounded(InputStream input, OutputStream output, long maxBytes, long expectedBytes = -1L) {
        if (expectedBytes > maxBytes) throw new GradleException('Trivy download exceeded maximum allowed size.')
        byte[] buffer = new byte[64 * 1024]
        long total = 0
        int count
        while ((count = input.read(buffer)) != -1) {
            if (count > maxBytes - total) throw new GradleException('Trivy download exceeded maximum allowed size.')
            total += count
            output.write(buffer, 0, count)
        }
        if (expectedBytes >= 0 && total != expectedBytes) throw new GradleException('Trivy download length mismatch.')
        return total
    }

    static String platformId() {
        String os = System.getProperty('os.name').toLowerCase(Locale.ROOT)
        String arch = System.getProperty('os.arch').toLowerCase(Locale.ROOT)
        String cpu = (arch in ['amd64', 'x86_64']) ? 'amd64' : (arch in ['aarch64', 'arm64'] ? 'arm64' : null)
        if (cpu == null) throw new GradleException('Unsupported Trivy architecture: ' + arch)
        if (os.contains('win')) {
            if (cpu != 'amd64') throw new GradleException('Windows ARM64 Trivy package is not supported.')
            return 'windows-amd64'
        }
        if (os.contains('mac')) return 'macos-' + cpu
        if (os.contains('linux')) return 'linux-' + cpu
        throw new GradleException('Unsupported Trivy operating system: ' + os)
    }

    static String archiveName(String version, String platform) {
        String suffix = [
            'windows-amd64': 'windows-64bit.zip',
            'linux-amd64'  : 'Linux-64bit.tar.gz',
            'linux-arm64'  : 'Linux-ARM64.tar.gz',
            'macos-amd64'  : 'macOS-64bit.tar.gz',
            'macos-arm64'  : 'macOS-ARM64.tar.gz'
        ][platform]
        if (!suffix) throw new GradleException('Unsupported Trivy platform: ' + platform)
        return 'trivy_' + version + '_' + suffix
    }

    static String checksumFor(String contents, String asset) {
        String hash = null
        for (String line : contents.readLines()) {
            def matcher = (line =~ /^([a-fA-F0-9]{64})\s+\*?(.+)$/)
            if (matcher.matches() && matcher.group(2).trim() == asset) {
                if (hash != null) throw new GradleException('Duplicate official SHA-256 entries for ' + asset)
                hash = matcher.group(1).toLowerCase(Locale.ROOT)
            }
        }
        if (hash == null) throw new GradleException('Official SHA-256 entry not found for ' + asset)
        return hash
    }

    private static String hexSha256(Path file) {
        MessageDigest digest = MessageDigest.getInstance('SHA-256')
        Files.newInputStream(file).withCloseable { stream ->
            byte[] buffer = new byte[64 * 1024]
            int count
            while ((count = stream.read(buffer)) != -1) digest.update(buffer, 0, count)
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    static String validateRequestedVersion(String requested) {
        if (requested == null) throw new GradleException('trivy.version is required')
        String version = requested.trim().replaceFirst(/^v/, '')
        if (version != 'latest' && !(version ==~ /\d+\.\d+\.\d+/)) {
            throw new GradleException('trivy.version must be latest or a stable version, for example 0.76.2')
        }
        return version
    }

    private boolean matchesInstalledVersion(File executable, String requested) {
        try {
            String output = runProcess(new ProcessBuilder(executable.absolutePath, '--version'),
                30_000L, 'checking installed Trivy version', gradleHome.toPath())
            return versionMatches(requested, output)
        } catch (Exception ex) {
            if (Thread.currentThread().isInterrupted()) throw ex
            logger.warn('Unable to verify version of Trivy from PATH; checking managed cache.')
            return false
        }
    }

    static boolean versionMatches(String requested, String output) {
        validateRequestedVersion(requested) == TrivyTaskBase.parseTrivyCliVersion(output)
    }

    private static String resolveVersion(String requested) {
        String version = validateRequestedVersion(requested)
        if (version == 'latest') {
            def metadata = new JsonSlurper().parseText(new String(
                fetch(URI.create('https://api.github.com/repos/aquasecurity/trivy/releases/latest'), MAX_TEXT_BYTES),
                StandardCharsets.UTF_8
            ))
            if (metadata.draft || metadata.prerelease) throw new GradleException('Latest Trivy GitHub release is not stable.')
            version = metadata.tag_name?.toString()?.replaceFirst(/^v/, '')
        }
        if (!(version ==~ /\d+\.\d+\.\d+/)) {
            throw new GradleException('trivy.version must be latest or a stable version, for example 0.76.2')
        }
        return version
    }

    static File onPath(String searchPath) {
        String name = System.getProperty('os.name').toLowerCase(Locale.ROOT).contains('win') ? 'trivy.exe' : 'trivy'
        for (String dir : searchPath.split(java.util.regex.Pattern.quote(File.pathSeparator))) {
            if (!dir) continue
            File candidate = new File(dir, name)
            if (candidate.isFile() && (name.endsWith('.exe') || candidate.canExecute())) return candidate
        }
        return null
    }

    private static boolean permissionError(Throwable error) {
        Throwable current = error
        while (current != null) {
            if (current instanceof AccessDeniedException || current instanceof SecurityException) return true
            if (current instanceof FileSystemException) {
                String reason = (current.reason ?: current.message ?: '').toLowerCase(Locale.ROOT)
                if (reason.contains('permission denied') || reason.contains('access is denied') ||
                    reason.contains('read-only') || reason.contains('operation not permitted')) return true
            }
            current = current.cause
        }
        return false
    }

    private static void deleteTree(Path folder) {
        if (folder == null || !Files.exists(folder, LinkOption.NOFOLLOW_LINKS)) return
        def walk = Files.walk(folder)
        try {
            walk.sorted(Comparator.reverseOrder()).forEach { Path file -> Files.deleteIfExists(file) }
        } finally {
            walk.close()
        }
    }

    private static byte[] fetch(URI initial, long maxBytes) {
        ByteArrayOutputStream output = new ByteArrayOutputStream()
        fetchTo(initial, maxBytes, output)
        return output.toByteArray()
    }

    private static void fetchTo(URI initial, long maxBytes, OutputStream output) {
        URI uri = initial
        for (int redirects = 0; redirects <= 8; redirects++) {
            if (uri.scheme != 'https' || uri.userInfo != null || !approvedHost(uri.host)) {
                throw new GradleException('Unsafe Trivy download destination: ' + uri)
            }
            HttpURLConnection conn = (HttpURLConnection) uri.toURL().openConnection()
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 20_000
            conn.readTimeout = 120_000
            conn.setRequestProperty('User-Agent', 'gradle-plugin-trivy/0.1.0')
            conn.setRequestProperty('Accept', 'application/vnd.github+json')
            if (uri.host == 'api.github.com' && System.getenv('GITHUB_TOKEN')) {
                conn.setRequestProperty('Authorization', 'Bearer ' + System.getenv('GITHUB_TOKEN'))
            }
            try {
                int status = conn.responseCode
                if (status in [301, 302, 303, 307, 308]) {
                    String location = conn.getHeaderField('Location')
                    if (!location) throw new GradleException('GitHub redirect without Location header.')
                    uri = uri.resolve(location)
                    continue
                }
                if (status != 200) throw new GradleException('GitHub download failed: HTTP ' + status + ' for ' + uri)
                long expected = conn.contentLengthLong
                conn.inputStream.withCloseable { stream ->
                    copyBounded(stream, output, maxBytes, expected)
                }
                return
            } finally {
                conn.disconnect()
            }
        }
        throw new GradleException('Too many GitHub release redirects.')
    }

    private static boolean approvedHost(String host) {
        host != null && (host == 'github.com' || host == 'api.github.com' ||
            host == 'githubusercontent.com' || host.endsWith('.githubusercontent.com'))
    }
}
