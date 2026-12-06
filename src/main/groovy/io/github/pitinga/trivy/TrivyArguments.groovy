package io.github.pitinga.trivy

import groovy.json.JsonSlurper
import org.gradle.api.GradleException

class TrivyArguments {
    static Map contract() {
        InputStream source = TrivyArguments.getResourceAsStream('contract.json')
        if (source == null) throw new GradleException('Missing Trivy CLI contract')
        source.withCloseable { new JsonSlurper().parse(it, 'UTF-8') as Map }
    }
    static String camel(String flag) {
        flag.replaceAll(/-([a-z])/) { all, letter -> letter.toUpperCase(Locale.ROOT) }
    }
    static String kebab(String name) {
        name.replaceAll(/[A-Z]/) { c -> '-' + c.toLowerCase(Locale.ROOT) }
    }
    static List<String> words(Object command) {
        List<String> parts = command instanceof Collection ? command.collect { it.toString() } :
            (command == null || !command.toString().trim() ? [] : command.toString().trim().split(/\s+/).toList())
        if (parts.any { !(it ==~ /[a-z][a-z0-9-]*/) }) throw new GradleException('Invalid Trivy command')
        parts
    }
    static Map<String, Object> options(TrivyExtension settings) {
        Map<String, Object> opts = new LinkedHashMap<>()
        contract().flags.each { meta ->
            Object value = settings.getProperty(meta.name as String)
            if (value != null && value != '') opts[meta.name as String] = value
        }
        settings.options.each { key, value ->
            if (!(key.toString() ==~ /[a-z][a-zA-Z0-9-]*/)) throw new GradleException('Invalid option name')
            String name = camel(key.toString())
            if (opts.containsKey(name)) throw new GradleException('Duplicate option: ' + name)
            if (value != null) opts[name] = value
        }
        opts
    }
    static List<String> values(Object value) {
        if (value instanceof Collection) return value.collect { it.toString() }
        if (value == null || value == '') return []
        String raw = value.toString()
        if (raw.trim().startsWith('[')) {
            def parsed = new JsonSlurper().parseText(raw)
            if (!(parsed instanceof List) || parsed.any { !(it instanceof String) }) throw new GradleException('Expected JSON string array')
            return parsed
        }
        raw.readLines().collect { it.trim() }.findAll { it }
    }
    static List<String> flags(Map<String, Object> opts) {
        Map meta = contract().flags.collectEntries { [(it.name):it] }
        List<String> result = []
        opts.each { name, value ->
            def info = meta[name]
            List vals = value instanceof Collection ? value.toList() : (info?.type == 'strings' ? values(value) : [value])
            if (info && info.type != 'strings' && vals.size() != 1) throw new GradleException('Expected scalar: ' + name)
            vals.each { v ->
                if (!(v instanceof CharSequence || v instanceof Boolean || v instanceof Number)) throw new GradleException('Invalid value: ' + name)
                String text = v.toString()
                if (info?.type == 'bool') {
                    if (!(text ==~ /(?i)true|false/)) throw new GradleException('Expected true or false: ' + name)
                    text = text.toLowerCase(Locale.ROOT)
                }
                if (info?.type == 'int' && !(text ==~ /-?\d+/)) throw new GradleException('Expected integer: ' + name)
                result.add('--' + (info?.flag ?: kebab(name)) + '=' + text)
            }
        }
        result
    }
    // Native StringSlice flags accept CSV as well as repeated options. Extract paths
    // without modifying the arguments sent to Trivy, including quoted CSV paths.
    static List<String> csvPaths(String raw) {
        if (!raw) return []
        List<String> result = []
        StringBuilder field = new StringBuilder()
        boolean quoted = false
        boolean closed = false
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i)
            if (quoted) {
                if (ch == '"') {
                    if (i + 1 < raw.length() && raw.charAt(i + 1) == '"') {
                        field.append('"')
                        i++
                    } else {
                        quoted = false
                        closed = true
                    }
                } else {
                    field.append(ch)
                }
            } else if (ch == ',') {
                result.add(field.toString())
                field.setLength(0)
                closed = false
            } else if (ch == '"' && field.length() == 0 && !closed) {
                quoted = true
            } else if (closed || ch == '"') {
                throw new GradleException('Invalid CSV in Trivy file option')
            } else {
                field.append(ch)
            }
        }
        if (quoted) throw new GradleException('Invalid CSV in Trivy file option')
        result.add(field.toString())
        return result.findAll { it }
    }

    static List<String> localInputPaths(Map opts) {
        List<String> scalar = ['input','config','ignorefile','secretConfig','ignorePolicy','template',
            'kubeconfig','cacert','redisCa','redisCert','redisKey']
        List<String> multiple = ['helmValues','helmSetFile','ansibleInventory','ansiblePlaybook',
            'ansibleExtraVars','tfVars','configFileSchemas','configCheck','configData']
        Set<String> result = new LinkedHashSet<>()
        scalar.each { name ->
            if (opts[name] instanceof CharSequence) {
                String raw = opts[name].toString()
                if (name != 'template' || raw.startsWith('@')) result.add(raw.replaceFirst(/^@/, ''))
                // Preserve the previous conservative check for inline templates, too.
                if (name == 'template' && !raw.startsWith('@')) result.add(raw)
            }
        }
        multiple.each { name ->
            values(opts[name]).each { raw ->
                csvPaths(raw).each { entry ->
                    String candidate = entry
                    if (name == 'helmSetFile') {
                        int separator = entry.indexOf('=')
                        candidate = separator >= 0 ? entry.substring(separator + 1) : entry
                    }
                    if (name != 'ansibleExtraVars' || candidate.startsWith('@')) {
                        result.add(candidate.replaceFirst(/^@/, ''))
                    }
                }
            }
        }
        result.findAll { it }.toList()
    }

    static boolean hasExplicitCredentials(Map opts) {
        ['password','registryToken','token','username','customHeaders'].any { name ->
            Object value = opts[name]
            value != null && value != '' && (!(value instanceof Collection) || !value.isEmpty())
        }
    }

    static boolean noTarget(Map opts) {
        ['help','version','generateDefaultConfig','downloadDbOnly','downloadJavaDbOnly'].any {
            opts[it]?.toString()?.equalsIgnoreCase('true')
        }
    }
}
