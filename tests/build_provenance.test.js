'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const { createManifest, verifyManifest, sourceSnapshot, verifyPayloadSources } = require('../scripts/build_provenance');
function fixture(t) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-provenance-'));
    t.after(() => { assert.equal(path.dirname(root), path.resolve(os.tmpdir())); fs.rmSync(root, { recursive: true, force: true }); });
    cp.execFileSync('git', ['init', '--quiet', root], { windowsHide: true });
    cp.execFileSync('git', ['-C', root, '-c', 'user.name=Provenance Test', '-c',
        'user.email=provenance@example.invalid', 'commit', '--quiet', '--allow-empty', '-m', 'fixture'], { windowsHide: true });
    fs.mkdirSync(path.join(root, 'rules'));
    fs.writeFileSync(path.join(root, 'rules', 'rules.json'), '{"rules":[]}');
    const buildDir = path.join(root, 'build'); fs.mkdirSync(buildDir);
    fs.writeFileSync(path.join(buildDir, 'CMakeCache.txt'), 'CMAKE_BUILD_TYPE:STRING=Release\nCMAKE_SYSTEM_VERSION:STRING=10.0.22621.0\nEDR_IMONITOR:STRING=OFF\nEDR_DRIVER_FEATURES:STRING=NONE\nCMAKE_CXX_COMPILER:FILEPATH=compiler\n');
    for (const name of ['edr.exe', 'edr_guard.exe', 'edr_rule_lint.exe', 'edr_alert_chain_probe.exe', 'edr_incident_chain_probe.exe', 'edr_reporter_ingest_probe.exe', 'edr_native_tests.exe', 'edr_sysmon_live_probe.exe'])
        fs.writeFileSync(path.join(buildDir, name), 'binary ' + name);
    const driverBuildDir = path.join(root, 'driver-build'); fs.mkdirSync(driverBuildDir);
    fs.writeFileSync(path.join(driverBuildDir, 'CMakeCache.txt'), 'CMAKE_BUILD_TYPE:STRING=Release\nEDR_DRIVER_FEATURES:STRING=ALL\nCMAKE_CXX_COMPILER:FILEPATH=compiler\n');
    const driverPath = path.join(driverBuildDir, 'edrdrv.sys'); fs.writeFileSync(driverPath, 'driver ALL');
    const tests = ['ctest', 'native', 'selftest', 'console', 'sigma', 'readme', 'agents', 'agents-tests', 'syslog', 'sysmon-runner', 'sysmon-probe', 'installer-maintenance', 'provenance-tests'].map(name => {
        const evidencePath = path.join(root, `${name}.log`);
        fs.writeFileSync(evidencePath, `${name} passed\n`);
        return { name, exit_code: 0, skipped: 0, command: ['gate', name], evidence_path: evidencePath };
    });
    return { root, buildDir, driverBuildDir, driverPath, tests, expectedSourceDigest: sourceSnapshot(root).digest };
}
test('provenance binds source bytes, build artifacts, variant and successful gates', t => {
    const options = fixture(t);
    const manifest = createManifest({ ...options, driverPath: options.driverPath, driverBuildDir: options.driverBuildDir });
    assert.equal(verifyManifest(manifest, options).valid, true);
    assert.equal(manifest.build.user_driver_features, 'NONE');
    assert.equal(manifest.build.driver.variant, 'ALL');
    assert.equal(manifest.build.artifacts['edr_guard.exe'].sha256.length, 64);
    fs.writeFileSync(path.join(options.root, 'rules', 'rules.json'), '{"rules":[{}]}');
    assert.throws(() => verifyManifest(manifest, options), /source.*changed/i);
});
test('provenance rejects binary drift and wrong driver variants', t => {
    const options = fixture(t);
    const manifest = createManifest({ ...options, driverPath: options.driverPath, driverBuildDir: options.driverBuildDir });
    assert.equal(verifyManifest(manifest, { ...options, driverPath: options.driverPath, driverBuildDir: options.driverBuildDir }).valid, true);
    assert.throws(() => verifyManifest(manifest, { ...options, driverPath: options.driverPath, driverBuildDir: undefined }), /driver build/i);
    fs.appendFileSync(path.join(options.buildDir, 'edr.exe'), 'changed');
    assert.throws(() => verifyManifest(manifest, options), /artifact.*changed/i);
});
test('provenance refuses absent, failing and missing mandatory gate evidence', t => {
    const options = fixture(t);
    assert.throws(() => verifyManifest(null, options), /manifest/i);
    assert.throws(() => createManifest({ ...options, tests: [] }), /gate/i);
    options.tests[0].exit_code = 1;
    assert.throws(() => createManifest(options), /gate/i);
});

test('provenance requires a successful syslog gate when creating and verifying manifests', t => {
    const valid = fixture(t);
    const manifest = createManifest(valid);

    const missingAtCreate = fixture(t);
    missingAtCreate.tests = missingAtCreate.tests.filter(row => row.name !== 'syslog');
    assert.throws(() => createManifest(missingAtCreate), /mandatory gate syslog/i);

    const failedAtCreate = fixture(t);
    failedAtCreate.tests.find(row => row.name === 'syslog').exit_code = 1;
    assert.throws(() => createManifest(failedAtCreate), /mandatory gate syslog/i);

    const missingAtVerify = structuredClone(manifest);
    missingAtVerify.tests = missingAtVerify.tests.filter(row => row.name !== 'syslog');
    assert.throws(() => verifyManifest(missingAtVerify, valid), /mandatory gate syslog/i);

    const failedAtVerify = structuredClone(manifest);
    failedAtVerify.tests.find(row => row.name === 'syslog').exit_code = 1;
    assert.throws(() => verifyManifest(failedAtVerify, valid), /mandatory gate syslog/i);
});

test('gate records require command and hash-verified existing evidence logs', t => {
    const options = fixture(t);
    const missingCommand = fixture(t);
    delete missingCommand.tests[0].command;
    assert.throws(() => createManifest(missingCommand), /gate .*successful result/i);
    const manifest = createManifest(options);
    assert.ok(manifest.tests.every(row => Array.isArray(row.command) && row.command.length > 0 &&
        /^[a-f0-9]{64}$/.test(row.evidence.sha256)));
    fs.appendFileSync(path.join(options.root, manifest.tests[0].evidence.path), 'changed after acceptance');
    assert.throws(() => verifyManifest(manifest, options), /gate evidence.*changed/i);
    const missingLog = fixture(t);
    fs.rmSync(missingLog.tests[0].evidence_path);
    assert.throws(() => createManifest(missingLog), /evidence log/i);
});

test('a driver manifest binds the independent driver build cache, not the user build cache', t => {
    const options = fixture(t);
    const manifest = createManifest({ ...options, driverPath: options.driverPath, driverBuildDir: options.driverBuildDir });
    assert.equal(manifest.build.user_driver_features, 'NONE');
    assert.equal(manifest.build.driver.variant, 'ALL');
    fs.writeFileSync(path.join(options.driverBuildDir, 'CMakeCache.txt'), 'CMAKE_BUILD_TYPE:STRING=Release\nEDR_DRIVER_FEATURES:STRING=WFP\nCMAKE_CXX_COMPILER:FILEPATH=compiler\n');
    assert.throws(() => verifyManifest(manifest, { ...options, driverPath: options.driverPath, driverBuildDir: options.driverBuildDir }), /driver build configuration/i);
});

test('the configured Windows SDK version is bound to acceptance', t => {
    const options = fixture(t);
    const manifest = createManifest(options);
    fs.writeFileSync(path.join(options.buildDir, 'CMakeCache.txt'), 'CMAKE_BUILD_TYPE:STRING=Release\nCMAKE_SYSTEM_VERSION:STRING=10.0.28000.0\nEDR_IMONITOR:STRING=OFF\nEDR_DRIVER_FEATURES:STRING=NONE\nCMAKE_CXX_COMPILER:FILEPATH=compiler\n');
    assert.throws(() => verifyManifest(manifest, options), /CMAKE_SYSTEM_VERSION/i);
});

test('used iMonitor SDK is rejected when its submodule worktree is dirty', t => {
    const options = fixture(t);
    const sdkSource = path.join(path.dirname(options.root), `${path.basename(options.root)}-sdk`);
    fs.mkdirSync(sdkSource); t.after(() => fs.rmSync(sdkSource, { recursive: true, force: true }));
    cp.execFileSync('git', ['init', '--quiet', sdkSource], { windowsHide: true });
    fs.writeFileSync(path.join(sdkSource, 'iMonitorSDK.h'), 'header');
    cp.execFileSync('git', ['-C', sdkSource, 'add', 'iMonitorSDK.h'], { windowsHide: true });
    cp.execFileSync('git', ['-C', sdkSource, '-c', 'user.name=Provenance Test', '-c', 'user.email=provenance@example.invalid', 'commit', '--quiet', '-m', 'sdk'], { windowsHide: true });
    cp.execFileSync('git', ['-C', options.root, '-c', 'protocol.file.allow=always', 'submodule', 'add', '--quiet', sdkSource, 'iMonitorSDK'], { windowsHide: true });
    const sdk = path.join(options.root, 'iMonitorSDK');
    cp.execFileSync('git', ['-C', options.root, '-c', 'user.name=Provenance Test', '-c', 'user.email=provenance@example.invalid', 'commit', '--quiet', '-m', 'sdk'], { windowsHide: true });
    fs.writeFileSync(path.join(sdk, 'iMonitorSDK.h'), 'dirty header');
    fs.writeFileSync(path.join(options.buildDir, 'CMakeCache.txt'), 'CMAKE_BUILD_TYPE:STRING=Release\nEDR_IMONITOR:STRING=ON\nEDR_DRIVER_FEATURES:STRING=NONE\nCMAKE_CXX_COMPILER:FILEPATH=compiler\n');
    fs.writeFileSync(path.join(options.buildDir, 'build.ninja'), 'build CMakeFiles/edr.dir/user/collector_imonitor.cpp.obj: CXX_COMPILER user/collector_imonitor.cpp\n');
    options.expectedSourceDigest = sourceSnapshot(options.root).digest;
    assert.throws(() => createManifest(options), /iMonitor.*dirty/i);
});

test('a source change between pre-build capture and manifest creation is rejected', t => {
    const options = fixture(t);
    fs.writeFileSync(path.join(options.root, 'rules', 'rules.json'), '{"rules":[{}]}');
    assert.throws(() => createManifest(options), /pre-build.*changed/i);
});

test('manifest file list must match the accepted source snapshot', t => {
    const options = fixture(t);
    const manifest = createManifest(options);
    const altered = structuredClone(manifest);
    delete altered.source.files['rules/rules.json'];
    assert.throws(() => verifyManifest(altered, options), /source.*(files|snapshot|changed)/i);
    assert.throws(() => verifyPayloadSources(altered, { root: options.root, payloadDir: options.root }),
        /source.*(files|snapshot|changed)/i);
});

test('snapshots capture tracked deletions and renames, including staged changes', t => {
    const { root } = fixture(t);
    const oldName = path.join(root, 'rules', 'old.json');
    const newName = path.join(root, 'rules', 'new.json');
    fs.writeFileSync(oldName, '{"old":true}');
    cp.execFileSync('git', ['-C', root, 'add', 'rules/old.json']);
    cp.execFileSync('git', ['-C', root, '-c', 'user.name=Provenance Test', '-c',
        'user.email=provenance@example.invalid', 'commit', '--quiet', '-m', 'tracked']);
    const original = sourceSnapshot(root);
    fs.renameSync(oldName, newName);
    const renamed = sourceSnapshot(root);
    assert.deepEqual(renamed.files['rules/old.json'], { deleted: true });
    assert.ok(renamed.files['rules/new.json'].sha256);
    assert.notEqual(renamed.digest, original.digest);
    cp.execFileSync('git', ['-C', root, 'add', '-A']);
    assert.deepEqual(sourceSnapshot(root), renamed);
    fs.unlinkSync(newName);
    const deleted = sourceSnapshot(root);
    assert.deepEqual(deleted.files['rules/new.json'], { deleted: true });
    assert.notEqual(deleted.digest, renamed.digest);
});

test('copied payload bytes must equal the inputs that passed acceptance', t => {
    const options = fixture(t);
    const manifest = createManifest(options);
    const payloadDir = path.join(options.root, 'payload');
    fs.mkdirSync(path.join(payloadDir, 'rules'), { recursive: true });
    fs.mkdirSync(path.join(payloadDir, 'runtime'));
    fs.copyFileSync(path.join(options.root, 'rules/rules.json'), path.join(payloadDir, 'rules/rules.json'));
    fs.copyFileSync(path.join(options.buildDir, 'edr.exe'), path.join(payloadDir, 'edr.exe'));
    fs.copyFileSync(path.join(options.buildDir, 'edr_guard.exe'), path.join(payloadDir, 'edr_guard.exe'));
    fs.copyFileSync(process.execPath, path.join(payloadDir, 'runtime/node.exe'));
    assert.equal(verifyPayloadSources(manifest, { root: options.root, payloadDir }).valid, true);
    fs.writeFileSync(path.join(payloadDir, 'rules/rules.json'), '{"rules":[{"id":"CHANGED"}]}');
    assert.throws(() => verifyPayloadSources(manifest, { root: options.root, payloadDir }), /copied payload differs/i);
});

test('payload rejects a deleted tracked rule left in the packaged output', t => {
    const options = fixture(t);
    const removed = path.join(options.root, 'rules', 'old.json');
    fs.writeFileSync(removed, '{}');
    cp.execFileSync('git', ['-C', options.root, 'add', 'rules/old.json']);
    cp.execFileSync('git', ['-C', options.root, '-c', 'user.name=Provenance Test', '-c',
        'user.email=provenance@example.invalid', 'commit', '--quiet', '-m', 'tracked']);
    fs.unlinkSync(removed);
    options.expectedSourceDigest = sourceSnapshot(options.root).digest;
    const manifest = createManifest(options);
    const payloadDir = path.join(options.root, 'payload');
    fs.mkdirSync(path.join(payloadDir, 'rules'), { recursive: true });
    fs.mkdirSync(path.join(payloadDir, 'runtime'));
    fs.copyFileSync(path.join(options.root, 'rules/rules.json'), path.join(payloadDir, 'rules/rules.json'));
    fs.copyFileSync(path.join(options.buildDir, 'edr.exe'), path.join(payloadDir, 'edr.exe'));
    fs.copyFileSync(path.join(options.buildDir, 'edr_guard.exe'), path.join(payloadDir, 'edr_guard.exe'));
    fs.copyFileSync(process.execPath, path.join(payloadDir, 'runtime/node.exe'));
    fs.writeFileSync(path.join(payloadDir, 'rules/old.json'), '{}');
    assert.throws(() => verifyPayloadSources(manifest, { root: options.root, payloadDir }), /deleted.*payload/i);
    fs.unlinkSync(path.join(payloadDir, 'rules/old.json'));
    assert.equal(verifyPayloadSources(manifest, { root: options.root, payloadDir }).valid, true);
});

test('every Windows CI gate has exactly one verifiable evidence record', t => {
    const options = fixture(t);
    const windows = fs.readFileSync(path.join(__dirname, '../scripts/ci_windows.ps1'), 'utf8');
    const names = Array.from(windows.matchAll(/^Invoke-Gate '([^']+)'/gm), hit => hit[1]);
    const expected = options.tests.map(row => row.name);
    assert.deepEqual(names.sort(), expected.sort());
    const manifest = createManifest(options);
    for (const name of names) {
        const item = manifest.tests.find(row => row.name === name);
        const rest = manifest.tests.filter(row => row.name !== name);
        const error = new RegExp('mandatory gate ' + name);
        for (const tests of [rest, [...manifest.tests, item], [...rest, { ...item, exit_code: 1 }]])
            assert.throws(() => verifyManifest({ ...manifest, tests }, options), error);
        assert.ok(item.evidence && !item.evidence_path);
        const log = path.join(options.root, item.evidence.path);
        const bytes = fs.readFileSync(log);
        fs.appendFileSync(log, 'extra');
        assert.throws(() => verifyManifest(manifest, options), /evidence/);
        fs.writeFileSync(log, bytes);
    }
    assert.throws(() => verifyManifest({ ...manifest, gate_contract: undefined }, options), /gate contract/);
});
