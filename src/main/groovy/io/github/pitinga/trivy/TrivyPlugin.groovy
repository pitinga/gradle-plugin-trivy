package io.github.pitinga.trivy

import org.gradle.api.GradleException
import org.gradle.api.configuration.BuildFeatures
import javax.inject.Inject
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.tasks.bundling.AbstractArchiveTask

abstract class TrivyPlugin implements Plugin<Project> {
    @Inject
    abstract BuildFeatures getBuildFeatures()

    @Override
    void apply(Project project) {
        TrivyExtension settings = project.extensions.create('trivy', TrivyExtension)
        final boolean configurationCacheActive = getBuildFeatures().configurationCache.active.get()

        def install = project.tasks.register('trivyInstall', TrivyInstallTask) { task ->
            task.group = 'verification'
            task.description = 'Find or download a verified Trivy executable'
        }

        def scan = project.tasks.register('trivy', TrivyScanTask) { task ->
            task.group = 'verification'
            task.description = 'Build and scan the JAR using rootfs by default; allow explicit scan targets'
            task.outputs.upToDateWhen { false } // vulnerability databases can change between runs
        }

        // All Project access and extension reads stay within Gradle's configuration phase.
        // Task actions consume only their explicitly configured properties.
        project.afterEvaluate {
            install.configure { task ->
                TrivyPlugin.configureInstaller(task, project, settings)
            }

            scan.configure { task ->
                TrivyPlugin.configureInstaller(task, project, settings)
                task.workingDirectory.set(project.layout.projectDirectory)
                Object command = project.providers.gradleProperty('trivyCommand').getOrElse(TrivyArguments.words(settings.command).join(' '))
                String mode = TrivyArguments.words(command).join(' ')
                task.scanMode.set(mode)
                String requestedTarget = project.providers.gradleProperty('trivyTarget').getOrElse(settings.target ?: '')
                Map<String, Object> opts = TrivyArguments.options(settings)
                ['Format':'format','Output':'output','SkipDirs':'skipDirs'].each { suffix, name ->
                    String supplied = project.providers.gradleProperty('trivy' + suffix).orNull
                    if (supplied != null) opts[name] = name == 'skipDirs' ? supplied.split(',').collect { it.trim() }.findAll { it } : supplied
                }
                boolean implicitArtifact = mode == 'rootfs' && !requestedTarget.trim() &&
                    settings.arguments.isEmpty() && !opts.input && !TrivyArguments.noTarget(opts)
                if (mode in ['fs','filesystem','config'] && !requestedTarget.trim() &&
                    settings.arguments.isEmpty() && !TrivyArguments.noTarget(opts)) requestedTarget = '.'
                if (implicitArtifact && !opts.containsKey('scanners')) opts.scanners = 'vuln'
                task.scanTarget.set(requestedTarget)
                task.extraArguments.set(settings.arguments.collect { it.toString() })
                task.skipDirs.set(TrivyArguments.values(opts.remove('skipDirs')))
                if (TrivyArguments.hasExplicitCredentials(opts)) {
                    // Reject before creating credential-bearing task state. Merely opting
                    // out of cache reuse is not sufficient on every supported Gradle version.
                    if (configurationCacheActive) {
                        throw new GradleException('Direct Trivy credentials are not supported with configuration cache. Use native TRIVY_* environment variables, or disable configuration cache.')
                    }
                    task.logger.warn('Direct Trivy credentials may appear in build diagnostics. Prefer native TRIVY_* environment variables.')
                }
                task.nativeFlags.set(TrivyArguments.flags(opts))
                task.reportFormat.set(opts.format?.toString() ?: 'table')
                task.reportOutputFile.set(opts.output?.toString() ?: '')
                task.localInputs.set(TrivyArguments.localInputPaths(opts))
                task.targetless.set(TrivyArguments.noTarget(opts))
                task.implicitArtifact.set(implicitArtifact)
                task.portableConsoleAllowed.set(!opts.containsKey('config') && !opts.containsKey('output'))
                if (implicitArtifact) {
                    def archive = project.tasks.findByName('bootJar') ?: project.tasks.findByName('jar')
                    if (archive instanceof AbstractArchiveTask) {
                        task.artifactFile.set(archive.archiveFile)
                        task.dependsOn(archive)
                    }
                }
            }
        }
    }

    static void configureInstaller(TrivyTaskBase task, Project project, TrivyExtension options) {
        task.trivyVersion.set(options.trivyVersion)
        task.autoInstall.set(options.autoInstall)
        task.preferInstalled.set(options.preferInstalled)
        task.gradleHomeDirectory.set(project.gradle.gradleUserHomeDir)
        task.rootDirectory.fileValue(project.rootDir)
    }
}
