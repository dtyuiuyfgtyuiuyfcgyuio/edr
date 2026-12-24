'use strict';

/* Source/build/test association, not a signature or a claim of publisher
 * identity. CI may attest this manifest separately. Never include runtime
 * ledgers, credentials, third-party checkout contents or machine state. */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const cp = require('node:child_process');
const REQUIRED_GATES = ['ctest', 'selftest', 'native', 'console', 'sigma', 'readme', 'agents', 'agents-tests',
    'syslog', 'sysmon-runner', 'sysmon-probe', 'installer-maintenance', 'provenance-tests'];
const REQUIRED_ARTIFACTS = ['edr.exe', 'edr_guard.exe', 'edr_rule_lint.exe', 'edr_alert_chain_probe.exe',
    'edr_incident_chain_probe.exe', 'edr_reporter_ingest_probe.exe', 'edr_native_tests.exe', 'edr_sysmon_live_probe.exe'];
const SOURCE = /^(?:(?:user|common|driver|cmake|config|rules|console|scripts|tests|packaging|docs)\/|(?:CMakeLists\.txt|README\.md|CODE_WIKI\.md|AGENTS\.md|CLAUDE\.md|\.gitmodules|\.gitattributes|\.gitignore|\.gitlab-ci\.yml)$|\.codex\/agents\/|\.cursor\/agents\/)/;
const TEXT = /\.(?:cpp|c|h|hpp|js|mjs|json|jsonl|html|css|svg|md|txt|ps1|py|cmake|yml|yaml|toml|iss|bat|cmd|inf|cs|csproj)$/i;
function digest(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }
function fileHash(file) { return digest(fs.readFileSync(file)); }
function artifactRecord(file) {
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`build artifact is not a regular file: ${path.basename(file)}`);
    return { path: path.basename(file), bytes: stat.size, sha256: fileHash(file) };
}
function git(root, args) { return cp.execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', windowsHide: true }); }
function sourceSnapshot(root) {
    root = path.resolve(root);
    const paths = git(root, ['ls-files', '--cached', '--others', '--exclude-standard', '-z']).split('\0');
    // Include staged deletions: they have left the index but still belong to
    // the source change represented by this snapshot. Treat renames as a
    // deletion plus the new file so staging does not change the digest.
    const stagedDeleted = git(root, ['diff', '--cached', '--name-only', '--diff-filter=D', '--no-renames', '-z']).split('\0');
    const worktreeDeleted = git(root, ['ls-files', '--deleted', '-z']).split('\0');
    const deleted = new Set([...stagedDeleted, ...worktreeDeleted]);
    const files = {};
    for (const name of [...new Set([...paths, ...stagedDeleted])].sort()) {
        if (!SOURCE.test(name) || (!TEXT.test(name) && !name.startsWith('.') && !name.startsWith('console/public/')) ||
            /(?:^|\/)(?:node_modules|dist|bin|obj)(?:\/|$)/.test(name) ||
            /(?:^|\/)(?:\.env[^/]*|[^/]*\.(?:pfx|p12|key))$/i.test(name) ||
            (name.endsWith('.jsonl') && !name.startsWith('tests/fixtures/'))) continue;
        const file = path.join(root, name);
        const relative = path.relative(root, file);
        if (relative.startsWith('..') || path.isAbsolute(relative)) throw new Error('source path escapes root');
        let stat;
        try { stat = fs.lstatSync(file); }
        catch (error) {
            if (error.code !== 'ENOENT' || !deleted.has(name)) throw error;
            files[name] = { deleted: true };
            continue;
        }
        if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`non-regular source input: ${name}`);
        files[name] = { bytes: stat.size, sha256: fileHash(file) };
    }
    return { digest: digest(JSON.stringify(files)), files };
}
function cacheValues(buildDir) {
    const entries = {};
    for (const line of fs.readFileSync(path.join(buildDir, 'CMakeCache.txt'), 'utf8').split(/\r?\n/)) {
        const match = /^([^#/][^:]*):[^=]+=(.*)$/.exec(line);
        if (match) entries[match[1]] = match[2];
    }
    return entries;
}
function assertGates(tests, root, materialize = false) {
    if (!Array.isArray(tests)) throw new Error('mandatory gate evidence is missing');
    for (const name of REQUIRED_GATES) {
        const rows = tests.filter(test => test?.name === name);
        if (rows.length !== 1 || rows[0].exit_code !== 0 ||
            !Number.isSafeInteger(rows[0].skipped) || rows[0].skipped < 0 ||
            !Array.isArray(rows[0].command) || rows[0].command.length === 0 ||
            rows[0].command.some(value => typeof value !== 'string' || value.length === 0))
            throw new Error(`mandatory gate ${name} has no unique successful result with an explicit skip count`);
        let evidencePath;
        if (materialize) {
            evidencePath = rows[0].evidence_path || (rows[0].evidence && rows[0].evidence.path);
            if (typeof evidencePath !== 'string' || !evidencePath) throw new Error(`mandatory gate ${name} evidence log is missing`);
            evidencePath = path.resolve(root, evidencePath);
            const relative = path.relative(root, evidencePath);
            if (relative.startsWith('..') || path.isAbsolute(relative)) throw new Error(`gate evidence path escapes repository: ${name}`);
            if (!fs.existsSync(evidencePath)) throw new Error(`mandatory gate ${name} evidence log is missing`);
            const stat = fs.lstatSync(evidencePath);
            if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`mandatory gate ${name} evidence is not a regular file`);
            rows[0].evidence = { path: relative.split(path.sep).join('/'), bytes: stat.size, sha256: fileHash(evidencePath) };
            delete rows[0].evidence_path;
        } else {
            const evidence = rows[0].evidence;
            if (!evidence || typeof evidence.path !== 'string' || !evidence.path ||
                !Number.isSafeInteger(evidence.bytes) || evidence.bytes < 0 || !/^[a-f0-9]{64}$/.test(evidence.sha256 || ''))
                throw new Error(`mandatory gate ${name} evidence log summary is missing`);
            evidencePath = path.resolve(root, evidence.path);
            const relative = path.relative(root, evidencePath);
            if (relative.startsWith('..') || path.isAbsolute(relative)) throw new Error(`gate evidence path escapes repository: ${name}`);
            if (!fs.existsSync(evidencePath)) throw new Error(`gate evidence changed or is missing: ${name}`);
            const stat = fs.lstatSync(evidencePath);
            if (!stat.isFile() || stat.isSymbolicLink() || stat.size !== evidence.bytes || fileHash(evidencePath) !== evidence.sha256)
                throw new Error(`gate evidence changed or is missing: ${name}`);
        }
    }
}
function imonitorUsage(cache, buildDir) {
    const mode = (cache.EDR_IMONITOR || '').toUpperCase();
    if (!['ON', 'OFF', 'AUTO'].includes(mode)) throw new Error('iMonitor build mode is missing or invalid');
    if (mode === 'OFF') return false;
    const ninja = path.join(buildDir, 'build.ninja');
    const makefile = path.join(buildDir, 'CMakeFiles', 'edr.dir', 'build.make');
    const sourceList = [ninja, makefile].find(file => fs.existsSync(file));
    if (!sourceList) throw new Error('cannot prove whether the iMonitor SDK was used by this build');
    const used = /(?:user\/|user\\)collector_imonitor\.cpp/.test(fs.readFileSync(sourceList, 'utf8'));
    if (mode === 'ON' && !used) throw new Error('EDR_IMONITOR=ON build does not contain the iMonitor collector');
    return used;
}
function imonitorProvenance(root, cache, buildDir) {
    if (!imonitorUsage(cache, buildDir)) return { used: false };
    const sdkDir = path.join(root, 'iMonitorSDK');
    const commit = git(sdkDir, ['rev-parse', '--verify', 'HEAD']).trim();
    const dirty = git(sdkDir, ['status', '--porcelain', '--untracked-files=all']).trim();
    if (dirty) throw new Error('iMonitor SDK submodule is dirty while the SDK is used');
    return { used: true, commit };
}
function driverBuildInfo(driverBuildDir, driverPath) {
    if (!driverBuildDir && !driverPath) return undefined;
    if (!driverBuildDir || !driverPath) throw new Error('driver build directory and driver artifact must be supplied together');
    const cache = cacheValues(path.resolve(driverBuildDir));
    const variant = (cache.EDR_DRIVER_FEATURES || '').toUpperCase();
    if (cache.CMAKE_BUILD_TYPE !== 'Release' || !['NONE', 'MINIFILTER', 'WFP', 'ALL'].includes(variant))
        throw new Error('driver build configuration is missing or not Release');
    const artifact = path.resolve(driverPath);
    return { variant, build_type: cache.CMAKE_BUILD_TYPE, compiler: cache.CMAKE_C_COMPILER || cache.CMAKE_CXX_COMPILER,
        artifact: artifactRecord(artifact) };
}
function createManifest({ root = path.resolve(__dirname, '..'), buildDir, tests, driverPath, driverBuildDir, expectedSourceDigest }) {
    root = path.resolve(root); buildDir = path.resolve(buildDir);
    assertGates(tests, root, true);
    const cache = cacheValues(buildDir);
    if (cache.CMAKE_BUILD_TYPE !== 'Release') throw new Error('manifest requires a Release build');
    const imonitor = imonitorProvenance(root, cache, buildDir);
    const driver = driverBuildInfo(driverBuildDir, driverPath);
    const source = sourceSnapshot(root);
    if (!/^[a-f0-9]{64}$/.test(expectedSourceDigest || '') || expectedSourceDigest !== source.digest)
        throw new Error('pre-build source snapshot is missing or source changed during acceptance');
    const artifacts = {};
    for (const name of REQUIRED_ARTIFACTS) {
        const file = path.join(buildDir, name);
        artifacts[name] = artifactRecord(file);
    }
    const commit = git(root, ['rev-parse', '--verify', 'HEAD']).trim();
    const manifest = { schema: 'edr.build.provenance.v2', gate_contract: 2, created_utc: new Date().toISOString(),
        source: { commit, ...source },
        build: { type: 'Release', imonitor: cache.EDR_IMONITOR, imonitor_sdk: imonitor,
            user_driver_features: cache.EDR_DRIVER_FEATURES,
            compiler: cache.CMAKE_CXX_COMPILER, windows_sdk: cache.CMAKE_SYSTEM_VERSION,
            node_version: process.version, node_sha256: fileHash(process.execPath), artifacts }, tests,
        acceptance: { local_gates: 'passed', field: 'not_attested', publication: 'not_attested' } };
    if (driver) manifest.build.driver = driver;
    return manifest;
}
function assertSourceSnapshot(manifest, root) {
    const current = sourceSnapshot(root);
    if (current.digest !== manifest.source?.digest ||
        !require('node:util').isDeepStrictEqual(current.files, manifest.source?.files))
        throw new Error('source snapshot files changed since build acceptance');
}
function verifyManifest(manifest, { root = path.resolve(__dirname, '..'), buildDir, driverPath, driverBuildDir } = {}) {
    if (!manifest || manifest.schema !== 'edr.build.provenance.v2') throw new Error('valid build manifest is required');
    root = path.resolve(root); buildDir = path.resolve(buildDir);
    if (manifest.gate_contract !== 2)
        throw new Error('legacy or unknown gate contract: rebuild before current acceptance');
    assertGates(manifest.tests, root, false);
    assertSourceSnapshot(manifest, root);
    const cache = cacheValues(buildDir);
    for (const [key, value] of [['CMAKE_BUILD_TYPE', manifest.build.type], ['EDR_IMONITOR', manifest.build.imonitor],
        ['EDR_DRIVER_FEATURES', manifest.build.user_driver_features], ['CMAKE_CXX_COMPILER', manifest.build.compiler],
        ['CMAKE_SYSTEM_VERSION', manifest.build.windows_sdk]])
        if (cache[key] !== value) throw new Error(`build configuration changed: ${key}`);
    const imonitor = imonitorProvenance(root, cache, buildDir);
    if (!require('node:util').isDeepStrictEqual(imonitor, manifest.build.imonitor_sdk))
        throw new Error('iMonitor SDK build provenance changed');
    const currentDriver = driverBuildInfo(driverBuildDir, driverPath);
    if (!!currentDriver !== !!manifest.build.driver || currentDriver &&
        (currentDriver.variant !== manifest.build.driver.variant || currentDriver.build_type !== manifest.build.driver.build_type ||
            currentDriver.compiler !== manifest.build.driver.compiler || currentDriver.artifact.bytes !== manifest.build.driver.artifact.bytes ||
            currentDriver.artifact.sha256 !== manifest.build.driver.artifact.sha256))
        throw new Error('driver build configuration or artifact differs from build acceptance');
    if (process.version !== manifest.build.node_version || fileHash(process.execPath) !== manifest.build.node_sha256)
        throw new Error('Node runtime differs from the accepted test runtime');
    for (const name of REQUIRED_ARTIFACTS) {
        const expected = manifest.build.artifacts[name];
        const actual = artifactRecord(path.join(buildDir, name));
        if (!expected || actual.bytes !== expected.bytes || actual.sha256 !== expected.sha256)
            throw new Error(`artifact changed since acceptance: ${name}`);
    }
    return { valid: true, source_digest: manifest.source.digest, driver_variant: manifest.build.driver?.variant || null };
}
function verifyPayloadSources(manifest, { root, payloadDir }) {
    assertSourceSnapshot(manifest, path.resolve(root));
    const mappings = new Map();
    for (const [name, expected] of Object.entries(manifest.source.files)) {
        if (expected.deleted === true) {
            let payloadName;
            if (/^rules\/[^/]+\.json$/.test(name) || name.startsWith('console/public/') ||
                /^console\/(?:package(?:-lock)?\.json|[^/]+\.js)$/.test(name) &&
                    !/\.test\.js$|\/(?:smoke_test|check_html_js|debug_export)\.js$/.test(name)) payloadName = name;
            else if (/^packaging\/windows\/(?:setup|access|maintenance)\.ps1$/.test(name))
                payloadName = 'installer/' + path.posix.basename(name);
            else if (name === 'packaging/windows/console-launcher.js') payloadName = 'console/installed-launcher.js';
            else if (name === 'config/edr.config.json') payloadName = 'config/edr.config.template.json';
            if (payloadName) {
                try { fs.lstatSync(path.join(payloadDir, payloadName)); }
                catch (error) { if (error.code === 'ENOENT') continue; throw error; }
                throw new Error(`deleted source remains in payload: ${payloadName}`);
            }
            continue;
        }
        if (/^rules\/[^/]+\.json$/.test(name) || name.startsWith('console/public/') ||
            /^console\/(?:package(?:-lock)?\.json|[^/]+\.js)$/.test(name) &&
                !/\.test\.js$|\/(?:smoke_test|check_html_js|debug_export)\.js$/.test(name))
            mappings.set(name, expected.sha256);
        if (/^packaging\/windows\/(?:setup|access|maintenance)\.ps1$/.test(name))
            mappings.set('installer/' + path.posix.basename(name), expected.sha256);
    }
    const launcher = manifest.source.files['packaging/windows/console-launcher.js'];
    if (launcher) mappings.set('console/installed-launcher.js', launcher.sha256);
    mappings.set('edr.exe', manifest.build.artifacts['edr.exe'].sha256);
    mappings.set('edr_guard.exe', manifest.build.artifacts['edr_guard.exe'].sha256);
    mappings.set('runtime/node.exe', manifest.build.node_sha256);
    for (const [name, expected] of mappings)
        if (!expected || fileHash(path.join(payloadDir, name)) !== expected)
            throw new Error(`copied payload differs from accepted input: ${name}`);
    if (manifest.source.files['config/edr.config.json']) {
        const expected = JSON.parse(fs.readFileSync(path.join(root, 'config/edr.config.json'), 'utf8'));
        expected.reporter.api_key = ''; expected.reporter.url = 'http://127.0.0.1:8080/ingest'; expected.reporter.enable = false;
        expected.response_channel.command_key_file = ''; expected.response_channel.enable = false;
        expected.auto_response.enable = false; expected.webhook.enable = false; expected.webhook.url = '';
        expected.enable_driver_collector = false; expected.enable_imonitor = false;
        const actual = JSON.parse(fs.readFileSync(path.join(payloadDir, 'config/edr.config.template.json'), 'utf8'));
        if (!require('node:util').isDeepStrictEqual(expected, actual))
            throw new Error('copied configuration differs from the accepted sanitized template');
    }
    return { valid: true, checked_source_copies: mappings.size };
}
if (require.main === module) {
    try {
        const [mode, ...argv] = process.argv.slice(2); const args = {};
        for (let i = 0; i < argv.length; i += 2) {
            if (!/^--[a-z-]+$/.test(argv[i]) || argv[i + 1] === undefined || args[argv[i]] !== undefined)
                throw new Error('expected unique --name value arguments');
            args[argv[i]] = argv[i + 1];
        }
        const options = { root: args['--root'] || path.resolve(__dirname, '..'),
            buildDir: args['--build-dir'], driverPath: args['--driver-path'], driverBuildDir: args['--driver-build-dir'] };
        if (mode === 'snapshot') {
            if (!args['--output']) throw new Error('--output is required');
            fs.writeFileSync(args['--output'], JSON.stringify(sourceSnapshot(options.root), null, 2) + '\n', { flag: 'wx' });
            console.log(JSON.stringify({ source_snapshot: args['--output'] }));
        } else if (mode === 'create') {
            if (!options.buildDir || !args['--source-snapshot']) throw new Error('--build-dir and --source-snapshot are required');
            if (!args['--test-results'] || !args['--output']) throw new Error('--test-results and --output are required');
            options.tests = JSON.parse(fs.readFileSync(args['--test-results'], 'utf8'));
            options.expectedSourceDigest = JSON.parse(fs.readFileSync(args['--source-snapshot'], 'utf8')).digest;
            const manifest = createManifest(options);
            fs.writeFileSync(args['--output'], JSON.stringify(manifest, null, 2) + '\n', { flag: 'wx' });
            console.log(JSON.stringify({ manifest: args['--output'], source_digest: manifest.source.digest }));
        } else if (mode === 'verify') {
            if (!options.buildDir) throw new Error('--build-dir is required');
            const manifest = JSON.parse(fs.readFileSync(args['--manifest'], 'utf8'));
            const result = verifyManifest(manifest, options);
            if (args['--payload-dir']) result.payload = verifyPayloadSources(manifest,
                { root: options.root, payloadDir: args['--payload-dir'] });
            console.log(JSON.stringify(result));
        } else throw new Error('mode must be snapshot, create or verify');
    } catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { sourceSnapshot, createManifest, verifyManifest, verifyPayloadSources, assertGates, imonitorProvenance };
