'use strict';

const fs = require('fs');
const path = require('path');

const PLAYBOOK_ACTIONS = Object.freeze(new Set(['terminate', 'quarantine', 'isolate', 'unisolate']));

const BUILTIN_PLAYBOOKS = Object.freeze([
    {
        id: 'ransomware-contain',
        name: 'ransomware-contain',
        description: 'Ransomware containment: terminate by alert pid \u2192 quarantine by sha256 \u2192 isolate host',
        steps: [
            { action: 'terminate', description: 'Terminate suspicious process (pid/createTime100ns from alert)' },
            { action: 'quarantine', description: 'Quarantine file by sha256 from alert' },
            { action: 'isolate', description: 'Isolate host (management IP exact match enforced)' },
        ],
    },
]);

function playbookFile(dataDir) {
    return path.join(dataDir, 'playbooks.jsonl');
}

function appendPlaybook(dataDir, playbook) {
    const file = playbookFile(dataDir);
    const descriptor = fs.openSync(file, 'a', 0o600);
    try {
        fs.writeFileSync(descriptor, `${JSON.stringify(playbook)}\n`, 'utf8');
        fs.fsyncSync(descriptor);
    } finally {
        fs.closeSync(descriptor);
    }
    try { fs.chmodSync(file, 0o600); } catch (_) {}
}

function loadPlaybooks(dataDir) {
    const map = new Map();
    for (const pb of BUILTIN_PLAYBOOKS) {
        map.set(pb.id, { ...pb, builtin: true });
    }
    const file = playbookFile(dataDir);
    if (!fs.existsSync(file)) return [...map.values()];
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch (_) { return [...map.values()]; }
    const lines = text.split(/\r?\n/).filter(Boolean);
    for (const line of lines) {
        try {
            const obj = JSON.parse(line);
            if (!obj || typeof obj.id !== 'string') continue;
            if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(obj.id)) continue;
            map.set(obj.id, obj);
        } catch (_) {}
    }
    return [...map.values()];
}

function findPlaybook(dataDir, id) {
    const list = loadPlaybooks(dataDir);
    return list.find(pb => pb.id === id) || null;
}

module.exports = {
    BUILTIN_PLAYBOOKS,
    PLAYBOOK_ACTIONS,
    playbookFile,
    appendPlaybook,
    loadPlaybooks,
    findPlaybook,
};
