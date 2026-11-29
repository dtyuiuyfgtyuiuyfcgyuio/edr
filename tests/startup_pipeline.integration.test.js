'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

test('unsupported pre-isolation configuration is rejected before response startup', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-isolation-config-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const config = path.join(directory, 'config.json');
    fs.writeFileSync(config, JSON.stringify({
        alerts_path: path.join(directory, 'alerts.jsonl'), eventlog: false,
        auto_response: { enable: true, isolate_before_terminate: true },
        response_channel: { enable: false }, enable_host_isolation: false,
    }));
    const result = spawnSync(process.env.EDR_BIN, ['--selftest', '--config', config,
        '--rules', path.resolve(__dirname, '../rules/rules.json')],
    { cwd: directory, encoding: 'utf8', windowsHide: true, timeout: 30000 });
    assert.ifError(result.error);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /auto_response\.isolate_before_terminate requires/);
    assert.equal(fs.existsSync(path.join(directory, 'alerts.jsonl')), false);
});

test('production selftest observes its first process event through the configured tree', t => {
    const executable = process.env.EDR_BIN;
    assert(executable, 'EDR_BIN must name the current built agent');
    const root = path.resolve(__dirname, '..');
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-startup-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const config = path.join(directory, 'config.json');
    fs.writeFileSync(config, JSON.stringify({
        alerts_path: path.join(directory, 'alerts.jsonl'), eventlog: false,
        enable_process_tree_enrich: true,
        reporter: { enable: false }, response_channel: { enable: false },
        auto_response: { enable: false }, correlation: { enable: false },
    }));
    const result = spawnSync(executable, ['--selftest', '--config', config,
        '--rules', path.join(root, 'rules', 'rules.json')],
    { cwd: directory, encoding: 'utf8', windowsHide: true, timeout: 30000 });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /selftest process_tree_observed=1/);
});
