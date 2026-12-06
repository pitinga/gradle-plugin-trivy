package io.github.pitinga.trivy

import org.junit.jupiter.api.Test
import static org.junit.jupiter.api.Assertions.*

class TrivyInstallerTest {
    @Test
    void usesLatestStableTrivyByDefaultWhilePreferringPath() {
        def settings = new TrivyExtension()
        assertEquals('latest', settings.trivyVersion)
        assertTrue(settings.preferInstalled)
        assertTrue(settings.autoInstall)
    }

    @Test
    void pinnedVersionRequiresExactCliMatch() {
        assertTrue(TrivyInstaller.versionMatches('v0.76.2', 'Version: 0.76.2\n'))
        assertFalse(TrivyInstaller.versionMatches('0.76.2', 'Version: 0.76.1\n'))
        assertFalse(TrivyInstaller.versionMatches('0.76.2', 'Version: 0.76.2-rc1\n'))
        assertFalse(TrivyInstaller.versionMatches('0.76.2', 'invalid output'))
        assertEquals('latest', TrivyInstaller.validateRequestedVersion('latest'))
        assertThrows(RuntimeException) { TrivyInstaller.validateRequestedVersion('not-a-version') }
    }

    @Test
    void correctOfficialAssetNames() {
        assertEquals('trivy_0.76.2_windows-64bit.zip', TrivyInstaller.archiveName('0.76.2', 'windows-amd64'))
        assertEquals('trivy_0.76.2_Linux-64bit.tar.gz', TrivyInstaller.archiveName('0.76.2', 'linux-amd64'))
        assertEquals('trivy_0.76.2_Linux-ARM64.tar.gz', TrivyInstaller.archiveName('0.76.2', 'linux-arm64'))
        assertEquals('trivy_0.76.2_macOS-64bit.tar.gz', TrivyInstaller.archiveName('0.76.2', 'macos-amd64'))
        assertEquals('trivy_0.76.2_macOS-ARM64.tar.gz', TrivyInstaller.archiveName('0.76.2', 'macos-arm64'))
    }

    @Test
    void parsesExactOfficialChecksumEntry() {
        String hash = 'a' * 64
        String content = ('b' * 64) + '  trivy_other.zip\n' +
            hash + '  trivy_0.76.2_windows-64bit.zip\n'
        assertEquals(hash, TrivyInstaller.checksumFor(content, 'trivy_0.76.2_windows-64bit.zip'))
        assertThrows(RuntimeException) {
            TrivyInstaller.checksumFor(content, 'trivy_unknown.zip')
        }
    }

    @Test
    void rejectsUnknownPlatforms() {
        assertThrows(RuntimeException) {
            TrivyInstaller.archiveName('0.76.2', 'windows-arm64')
        }
    }
    @Test
    void rejectsTamperedOrLegacyCache() {
        def dir = java.nio.file.Files.createTempDirectory('trivy-cache-test')
        try {
            def bin = dir.resolve('trivy')
            def marker = dir.resolve('.verified')
            java.nio.file.Files.writeString(bin, 'original')
            String hash = java.security.MessageDigest.getInstance('SHA-256').digest('original'.getBytes('UTF-8')).encodeHex().toString()
            java.nio.file.Files.writeString(marker, hash)
            assertTrue(TrivyInstaller.verified(dir, bin))
            java.nio.file.Files.writeString(bin, 'modified')
            assertFalse(TrivyInstaller.verified(dir, bin))
            java.nio.file.Files.writeString(marker, hash + ' archive.tar.gz')
            assertFalse(TrivyInstaller.verified(dir, bin))
        } finally { dir.toFile().deleteDir() }
    }
    @Test
    void zipExtractionBoundsExecutableAndLeavesUnrelatedFilesUntouched() {
        def dir = java.nio.file.Files.createTempDirectory('trivy-zip-test')
        try {
            def archive = dir.resolve('release.zip')
            def output = java.nio.file.Files.createDirectory(dir.resolve('output'))
            byte[] bytes = [1, 2, 3, 4] as byte[]
            new java.util.zip.ZipOutputStream(java.nio.file.Files.newOutputStream(archive)).withCloseable { zip ->
                zip.putNextEntry(new java.util.zip.ZipEntry('unrelated.txt'))
                zip.write(new byte[100])
                zip.closeEntry()
                zip.putNextEntry(new java.util.zip.ZipEntry('trivy.exe'))
                zip.write(bytes)
                zip.closeEntry()
            }
            assertThrows(RuntimeException) { TrivyInstaller.extractZipBinary(archive, output, 'trivy.exe', 3L) }
            assertFalse(java.nio.file.Files.exists(output.resolve('trivy.exe')))
            TrivyInstaller.extractZipBinary(archive, output, 'trivy.exe', 4L)
            assertArrayEquals(bytes, java.nio.file.Files.readAllBytes(output.resolve('trivy.exe')))
            assertFalse(java.nio.file.Files.exists(output.resolve('unrelated.txt')))
            assertThrows(Exception) { TrivyInstaller.extractZipBinary(archive, output, 'trivy.exe', 4L) }
            assertArrayEquals(bytes, java.nio.file.Files.readAllBytes(output.resolve('trivy.exe')))
            assertThrows(RuntimeException) { TrivyInstaller.extractZipBinary(archive, output, 'missing.exe', 4L) }
        } finally { dir.toFile().deleteDir() }
    }

    @Test
    void boundsDownloadStreamingAndRejectsTruncation() {
        byte[] bytes = [1, 2, 3, 4] as byte[]
        def output = new ByteArrayOutputStream()
        assertEquals(4L, TrivyInstaller.copyBounded(new ByteArrayInputStream(bytes), output, 4L, 4L))
        assertArrayEquals(bytes, output.toByteArray())
        assertThrows(RuntimeException) {
            TrivyInstaller.copyBounded(new ByteArrayInputStream(bytes), new ByteArrayOutputStream(), 3L)
        }
        assertThrows(RuntimeException) {
            TrivyInstaller.copyBounded(new ByteArrayInputStream(bytes), new ByteArrayOutputStream(), 5L, 5L)
        }
        assertThrows(RuntimeException) {
            TrivyInstaller.copyBounded(new ByteArrayInputStream(bytes), new ByteArrayOutputStream(), 3L, 4L)
        }
    }

    @Test
    void subprocessDeadlineDoesNotWaitForOutputEof() {
        def dir = java.nio.file.Files.createTempDirectory('trivy-process-test')
        try {
            def windows = System.getProperty('os.name').toLowerCase(Locale.ROOT).contains('win')
            def javaExecutable = new File(System.getProperty('java.home'), 'bin/java' + (windows ? '.exe' : ''))
            def source = dir.resolve('Slow.java')
            java.nio.file.Files.writeString(source, 'class Slow { public static void main(String[] args) throws Exception { Thread.sleep(30000); } }')
            long start = System.nanoTime()
            def error = assertThrows(RuntimeException) {
                TrivyInstaller.runProcess(new ProcessBuilder(javaExecutable.absolutePath, source.toString()), 500L, 'testing timeout', dir)
            }
            assertTrue(error.message.contains('Timed out'), error.message)
            assertTrue(java.util.concurrent.TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - start) < 10)
            assertFalse(dir.toFile().listFiles().any { it.name.endsWith('.log') })
        } finally { dir.toFile().deleteDir() }
    }

    @Test
    void subprocessCanEmitMoreThanPipeCapacity() {
        def dir = java.nio.file.Files.createTempDirectory('trivy-output-test')
        try {
            def windows = System.getProperty('os.name').toLowerCase(Locale.ROOT).contains('win')
            def javaExecutable = new File(System.getProperty('java.home'), 'bin/java' + (windows ? '.exe' : ''))
            def source = dir.resolve('Verbose.java')
            java.nio.file.Files.writeString(source, 'class Verbose { public static void main(String[] args) { System.err.print("x".repeat(200000)); } }')
            def details = TrivyInstaller.runProcess(new ProcessBuilder(javaExecutable.absolutePath, source.toString()), 30000L, 'testing output', dir)
            assertEquals(65536, details.length())
            assertFalse(dir.toFile().listFiles().any { it.name.endsWith('.log') })
        } finally { dir.toFile().deleteDir() }
    }


    @Test
    void tarExtractionBoundsExecutableAndRejectsDuplicateMembers() {
        org.junit.jupiter.api.Assumptions.assumeFalse(System.getProperty('os.name').toLowerCase(Locale.ROOT).contains('win'))
        def dir = java.nio.file.Files.createTempDirectory('trivy-tar-test')
        try {
            def archive = dir.resolve('release.tar.gz')
            def duplicate = dir.resolve('duplicate.tar.gz')
            def input = java.nio.file.Files.createDirectory(dir.resolve('input'))
            def output = java.nio.file.Files.createDirectory(dir.resolve('output'))
            byte[] bytes = [1, 2, 3, 4] as byte[]
            java.nio.file.Files.write(input.resolve('trivy'), bytes)
            java.nio.file.Files.write(input.resolve('unrelated'), new byte[100])
            assertEquals(0, new ProcessBuilder('tar', '-czf', archive.toString(), '-C', input.toString(), 'trivy', 'unrelated').inheritIO().start().waitFor())
            assertEquals(0, new ProcessBuilder('tar', '-czf', duplicate.toString(), '-C', input.toString(), 'trivy', 'trivy').inheritIO().start().waitFor())
            assertThrows(RuntimeException) { TrivyInstaller.extractTarBinary(archive, output, 'trivy', 3L) }
            assertFalse(java.nio.file.Files.exists(output.resolve('trivy')))
            assertThrows(RuntimeException) { TrivyInstaller.extractTarBinary(duplicate, output, 'trivy', 10L) }
            assertFalse(java.nio.file.Files.exists(output.resolve('trivy')))
            TrivyInstaller.extractTarBinary(archive, output, 'trivy', 4L)
            assertArrayEquals(bytes, java.nio.file.Files.readAllBytes(output.resolve('trivy')))
            assertFalse(java.nio.file.Files.exists(output.resolve('unrelated')))
            assertThrows(Exception) { TrivyInstaller.extractTarBinary(archive, output, 'trivy', 4L) }
            assertArrayEquals(bytes, java.nio.file.Files.readAllBytes(output.resolve('trivy')))
        } finally { dir.toFile().deleteDir() }
    }

    @Test
    void pathSelectionAndPinnedMismatchUseVerifiedManagedCache() {
        org.junit.jupiter.api.Assumptions.assumeFalse(System.getProperty('os.name').toLowerCase(Locale.ROOT).contains('win'))
        def dir = java.nio.file.Files.createTempDirectory('trivy-path-test')
        try {
            def home = java.nio.file.Files.createDirectory(dir.resolve('home'))
            def project = java.nio.file.Files.createDirectory(dir.resolve('project'))
            def bin = java.nio.file.Files.createDirectory(dir.resolve('bin'))
            def installed = bin.resolve('trivy')
            java.nio.file.Files.writeString(installed, '#!/bin/sh\nprintf "Version: 0.76.2\\n"\n')
            assertTrue(installed.toFile().setExecutable(true))
            def cached = home.resolve('trivy/0.76.2').resolve(TrivyInstaller.platformId())
            java.nio.file.Files.createDirectories(cached)
            def managed = cached.resolve('trivy')
            java.nio.file.Files.writeString(managed, 'verified fixture')
            String hash = java.security.MessageDigest.getInstance('SHA-256').digest('verified fixture'.getBytes('UTF-8')).encodeHex().toString()
            java.nio.file.Files.writeString(cached.resolve('.verified'), hash)
            def cfg = new TrivyExtension(trivyVersion: '0.76.2', autoInstall: false, preferInstalled: true)
            def installer = new TrivyInstaller(home.toFile(), project.toFile(), org.gradle.api.logging.Logging.getLogger(TrivyInstaller), cfg)
            assertEquals(installed.toFile(), installer.resolve(bin.toString()))
            java.nio.file.Files.writeString(installed, '#!/bin/sh\nprintf "Version: 0.0.1\\n"\n')
            assertEquals(managed.toFile(), installer.resolve(bin.toString()))
            java.nio.file.Files.writeString(installed, '#!/bin/sh\nexit 1\n')
            assertEquals(managed.toFile(), installer.resolve(bin.toString()))
            cfg.trivyVersion = 'latest'
            assertEquals(installed.toFile(), installer.resolve(bin.toString()))
            cfg.trivyVersion = '0.76.2'
            cfg.preferInstalled = false
            assertEquals(managed.toFile(), installer.resolve(bin.toString()))
            cfg.preferInstalled = true
            assertTrue(installed.toFile().setExecutable(false))
            assertNull(TrivyInstaller.onPath(bin.toString()))
            assertEquals(managed.toFile(), installer.resolve(bin.toString()))
        } finally { dir.toFile().deleteDir() }
    }

    @Test
    void rejectsDuplicateOrConflictingOfficialChecksums() {
        String asset = 'trivy_fixture.tar.gz'
        String first = ('a' * 64) + '  ' + asset + '\n'
        assertEquals('a' * 64, TrivyInstaller.checksumFor(first, asset))
        for (String hash : ['a' * 64, 'b' * 64]) {
            def failure = assertThrows(RuntimeException) {
                TrivyInstaller.checksumFor(first + hash + ' *' + asset + '\n', asset)
            }
            assertTrue(failure.message.contains('Duplicate official SHA-256'), failure.message)
        }
    }

    @Test
    void permissionDeniedSharedCacheFallsBackToVerifiedProjectCache() {
        def files = java.nio.file.Files
        def dir = files.createTempDirectory('trivy-permission-test')
        def shared = null
        def original = null
        try {
            org.junit.jupiter.api.Assumptions.assumeTrue(files.getFileStore(dir).supportsFileAttributeView('posix'))
            def home = files.createDirectory(dir.resolve('home'))
            def project = files.createDirectory(dir.resolve('project'))
            shared = files.createDirectory(home.resolve('trivy'))
            def managedDir = project.resolve('.gradle/trivy/0.76.2').resolve(TrivyInstaller.platformId())
            files.createDirectories(managedDir)
            def managed = managedDir.resolve('trivy')
            files.writeString(managed, 'verified fixture')
            String hash = java.security.MessageDigest.getInstance('SHA-256').digest('verified fixture'.getBytes('UTF-8')).encodeHex().toString()
            files.writeString(managedDir.resolve('.verified'), hash)
            original = files.getPosixFilePermissions(shared)
            files.setPosixFilePermissions(shared, java.nio.file.attribute.PosixFilePermissions.fromString('r-x------'))
            // Privileged users may bypass mode bits; do not perform a network download.
            boolean denied = false
            try { files.createFile(shared.resolve('probe')) }
            catch (java.nio.file.AccessDeniedException ignored) { denied = true }
            org.junit.jupiter.api.Assumptions.assumeTrue(denied, 'Shared-cache write must be denied by the OS')
            def cfg = new TrivyExtension(trivyVersion: '0.76.2', autoInstall: true, preferInstalled: false)
            def installer = new TrivyInstaller(home.toFile(), project.toFile(), org.gradle.api.logging.Logging.getLogger(TrivyInstaller), cfg)
            assertEquals(managed.toFile(), installer.resolve(''))
            assertFalse(files.exists(shared.resolve('.install.lock')))
        } finally {
            if (shared != null && original != null) files.setPosixFilePermissions(shared, original)
            dir.toFile().deleteDir()
        }
    }
}
