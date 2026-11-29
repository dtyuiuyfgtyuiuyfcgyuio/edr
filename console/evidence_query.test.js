'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { queryEvidence } = require('./evidence_query');

function manifest(ruleId, generatedAt = '2026-11-08T00:00:00Z') {
    return JSON.stringify({ schema: 'edr.snapshot.manifest.v1', ruleId, severity: 'high', generatedAt });
}

async function fixture(t) {
    const directory = await fsp.mkdtemp(path.join(os.tmpdir(), 'edr-evidence-query-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    return directory;
}

test('directory access errors fail closed instead of returning a complete empty list', async t => {
    const directory = await fixture(t);
    await assert.rejects(queryEvidence({ directory, openDirectory: async () => {
        const error = new Error('denied'); error.code = 'EACCES'; throw error;
    } }), error => error.code === 'EACCES');
});

test('corrupt manifests fail closed instead of disappearing from the result', async t => {
    const directory = await fixture(t);
    const requestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    await fsp.mkdir(path.join(directory, requestId));
    await fsp.writeFile(path.join(directory, requestId, 'manifest.json'), '{broken');
    await assert.rejects(queryEvidence({ directory }), error => error.code === 'evidence_manifest_invalid');
});

test('missing manifests remain visible with an explicit missing status', async t => {
    const directory = await fixture(t);
    const requestId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    await fsp.mkdir(path.join(directory, requestId));
    const result = await queryEvidence({ directory });
    assert.equal(result.complete, true);
    assert.equal(result.total, 1);
    assert.equal(result.evidence[0].manifestStatus, 'missing');
    assert.deepEqual(result.manifestSummary.states, { missing: 1 });
});

test('alert-cache-only rows identify their volatile metadata source', async t => {
    const directory = await fixture(t);
    const requestId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
    const result = await queryEvidence({ directory, alerts: [{
        requestId, rule: 'R', severity: 'high', timestamp: '2026-11-08T00:00:00Z',
    }] });
    assert.equal(result.evidence[0].manifestStatus, 'alert-cache-only');
    assert.deepEqual(result.manifestSummary.states, { 'alert-cache-only': 1 });
});

test('UUID symlink entries fail closed instead of being skipped as non-directories', async t => {
    const directory = await fixture(t);
    const outside = await fsp.mkdtemp(path.join(os.tmpdir(), 'edr-evidence-outside-'));
    t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
    await fsp.writeFile(path.join(outside, 'manifest.json'), manifest('EXTERNAL'));
    const requestId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';
    try { await fsp.symlink(outside, path.join(directory, requestId), 'junction'); }
    catch (error) { t.skip(`junction creation is unavailable: ${error.code}`); return; }
    await assert.rejects(queryEvidence({ directory }), error => error.code === 'evidence_query_reparse_point');
});

test('timestamp sorting uses parsed instants and places invalid or missing times last', async t => {
    const directory = await fixture(t);
    const result = await queryEvidence({ directory, alerts: [
        { requestId: '11111111-1111-4111-8111-111111111111', timestamp: '2026-01-01T00:00:00Z' },
        { requestId: '22222222-2222-4222-8222-222222222222', timestamp: '2026-01-01T02:00:00+02:00' },
        { requestId: '33333333-3333-4333-8333-333333333333', timestamp: '2026-01-01T01:00:00+01:00' },
        { requestId: '44444444-4444-4444-8444-444444444444', timestamp: 'not-a-time' },
        { requestId: '55555555-5555-4555-8555-555555555555' },
    ] });
    assert.deepEqual(result.evidence.map(item => item.requestId), [
        '11111111-1111-4111-8111-111111111111',
        '22222222-2222-4222-8222-222222222222',
        '33333333-3333-4333-8333-333333333333',
        '44444444-4444-4444-8444-444444444444',
        '55555555-5555-4555-8555-555555555555',
    ]);
});

test('missing manifests identify cached metadata as alert-derived', async t => {
    const directory = await fixture(t);
    const requestId = '66666666-6666-4666-8666-666666666666';
    await fsp.mkdir(path.join(directory, requestId));
    const result = await queryEvidence({ directory, alerts: [{ requestId, rule: 'CACHE-RULE' }] });
    assert.equal(result.evidence[0].manifestStatus, 'missing');
    assert.equal(result.evidence[0].metadataSource, 'alert-cache');
    assert.equal(result.evidence[0].rule, 'CACHE-RULE');
});

test('root and evidence parent reparse points are rejected', async t => {
    const directory = await fixture(t);
    const requestId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';
    await fsp.mkdir(path.join(directory, requestId));
    await fsp.writeFile(path.join(directory, requestId, 'manifest.json'), manifest('R'));
    const rootLstat = fsp.lstat.bind(fsp);
    await assert.rejects(queryEvidence({ directory, lstatPath: async target => {
        if (target === directory) return { isSymbolicLink: () => true };
        return rootLstat(target);
    } }), error => error.code === 'evidence_query_reparse_point');
    await assert.rejects(queryEvidence({ directory, lstatPath: async target => {
        if (target === path.join(directory, requestId)) return { isSymbolicLink: () => true };
        return rootLstat(target);
    } }), error => error.code === 'evidence_query_reparse_point');
});

test('evidence parent identity changes during a read are rejected', async t => {
    const directory = await fixture(t);
    const requestId = 'ffffffff-ffff-4fff-8fff-ffffffffffff';
    const parent = path.join(directory, requestId);
    await fsp.mkdir(parent);
    await fsp.writeFile(path.join(parent, 'manifest.json'), manifest('R'));
    const original = await fsp.lstat(parent, { bigint: true });
    let parentChecks = 0;
    let caught;
    try { await queryEvidence({ directory, lstatPath: async target => {
        if (target === parent && ++parentChecks > 2) return {
            dev: original.dev, ino: original.ino + 1n, size: original.size, mtimeNs: original.mtimeNs,
            isSymbolicLink: () => false, isDirectory: () => true,
        };
        return fsp.lstat(target, { bigint: true });
    } }); } catch (error) { caught = error; }
    assert.equal(parentChecks, 3);
    assert.equal(caught?.code, 'evidence_query_changed');
});

test('budget exhaustion reports an incomplete scanned window with unknown total', async t => {
    const directory = await fixture(t);
    for (const id of ['aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb']) {
        await fsp.mkdir(path.join(directory, id));
        await fsp.writeFile(path.join(directory, id, 'manifest.json'), manifest(id));
    }
    const result = await queryEvidence({ directory, maxDirectories: 1, alerts: [{
        requestId: '12121212-1212-4212-8212-121212121212', rule: 'CACHE',
    }] });
    assert.equal(result.complete, false);
    assert.equal(result.total, null);
    assert.equal(result.window.directoriesScanned, 1);
    assert.equal(result.window.order, 'timestamp-desc-within-filesystem-enumeration-window');
    assert.equal(result.window.includesAlertCacheRows, true);
});

test('non-request-id directory entries consume a separate enumeration budget', async t => {
    const directory = await fixture(t);
    for (const name of ['ordinary-a', 'ordinary-b', 'ordinary-c']) await fsp.mkdir(path.join(directory, name));
    const result = await queryEvidence({ directory, maxEntries: 2 });
    assert.equal(result.complete, false);
    assert.equal(result.total, null);
    assert.equal(result.scanned.entries, 2);
    assert.equal(result.window.maxEntries, 2);
    assert.equal(result.window.reason, 'entry_budget');
});

test('byte budget counts every byte read and never probes beyond the cap', async t => {
    const directory = await fixture(t);
    const ids = ['77777777-7777-4777-8777-777777777777', '88888888-8888-4888-8888-888888888888'];
    const first = manifest('A');
    const second = manifest('B');
    for (const [id, value] of [[ids[0], first], [ids[1], second]]) {
        await fsp.mkdir(path.join(directory, id));
        await fsp.writeFile(path.join(directory, id, 'manifest.json'), value);
    }
    const maxBytes = Buffer.byteLength(first) + 2;
    const result = await queryEvidence({ directory, maxBytes });
    assert.equal(result.complete, false);
    assert.equal(result.window.reason, 'byte_budget');
    assert.equal(result.scanned.manifestBytes, Buffer.byteLength(first));
    assert.ok(result.scanned.manifestBytes <= maxBytes);
});

test('manifest growth during a bounded read is detected without reading past the byte cap', async t => {
    const directory = await fixture(t);
    const id = '99999999-9999-4999-8999-999999999999';
    const parent = path.join(directory, id);
    const manifestPath = path.join(parent, 'manifest.json');
    await fsp.mkdir(parent);
    const content = manifest('GROW');
    await fsp.writeFile(manifestPath, content);
    let bytesReturned = 0;
    let appended = false;
    const openFile = async (...args) => {
        const handle = await fsp.open(...args);
        return {
            stat: (...statArgs) => handle.stat(...statArgs),
            close: () => handle.close(),
            read: async (...readArgs) => {
                if (!appended) {
                    appended = true;
                    fs.appendFileSync(manifestPath, ' ');
                }
                const result = await handle.read(...readArgs);
                bytesReturned += result.bytesRead;
                return result;
            },
        };
    };
    await assert.rejects(queryEvidence({ directory, maxBytes: Buffer.byteLength(content), openFile }),
        error => error.code === 'evidence_query_changed');
    assert.equal(bytesReturned, Buffer.byteLength(content));
});

test('fully scanned small and large directories retain exact totals and latest timestamp ordering', async t => {
    const directory = await fixture(t);
    const count = 120;
    for (let i = 0; i < count; i += 1) {
        const id = `${String(i).padStart(8, '0')}-aaaa-4aaa-8aaa-${String(i).padStart(12, '0')}`;
        await fsp.mkdir(path.join(directory, id));
        await fsp.writeFile(path.join(directory, id, 'manifest.json'), manifest(`R${i}`, new Date(1700000000000 + i * 1000).toISOString()));
    }
    const result = await queryEvidence({ directory, limit: 1, offset: 0 });
    assert.equal(result.complete, true);
    assert.equal(result.total, count);
    assert.equal(result.evidence[0].rule, `R${count - 1}`);
});

test('slow asynchronous directory enumeration allows event-loop health work and concurrent bounded queries', async t => {
    const directory = await fixture(t);
    for (let i = 0; i < 80; i += 1) {
        const id = `${String(i + 1000).padStart(8, '0')}-aaaa-4aaa-8aaa-${String(i).padStart(12, '0')}`;
        await fsp.mkdir(path.join(directory, id));
        await fsp.writeFile(path.join(directory, id, 'manifest.json'), manifest(`R${i}`));
    }
    let healthTicks = 0;
    const timer = setInterval(() => { healthTicks += 1; }, 1);
    try {
        const [first, second] = await Promise.all([
            queryEvidence({ directory, maxDirectories: 100 }),
            queryEvidence({ directory, maxDirectories: 100 }),
        ]);
        assert.equal(first.total, 80);
        assert.equal(second.total, 80);
        assert.ok(healthTicks > 0, 'event loop should service health timer during scans');
    } finally {
        clearInterval(timer);
    }
});

test('offset beyond a partial window is explicitly out of window, not an empty complete page', async t => {
    const directory = await fixture(t);
    const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    await fsp.mkdir(path.join(directory, id));
    await fsp.writeFile(path.join(directory, id, 'manifest.json'), manifest('R'));
    const result = await queryEvidence({ directory, maxBytes: 1, offset: 10 });
    assert.equal(result.complete, false);
    assert.equal(result.total, null);
    assert.equal(result.offsetInWindow, false);
});
