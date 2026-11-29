'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { ProcessInventory, MAX_PROCESSES } = require('./process_inventory');

test('process inventory caps 100000 unique instances and evicts the oldest first', () => {
    const inventory = new ProcessInventory();
    for (let index = 0; index < 100000; index += 1) {
        const key = `sensor-a:guid:${index}`;
        inventory.set(key, { processKey: key });
    }

    assert.equal(inventory.size, MAX_PROCESSES);
    assert.equal(inventory.has('sensor-a:guid:0'), false);
    assert.equal(inventory.has('sensor-a:guid:79999'), false);
    assert.equal(inventory.has('sensor-a:guid:80000'), true);
    assert.equal(inventory.has('sensor-a:guid:99999'), true);
    assert.deepEqual(inventory.metadata(), { retained: 20000, evicted: 80000, truncated: true });
});

test('updating an existing process does not move it behind newer identities in FIFO order', () => {
    const inventory = new ProcessInventory(2);
    inventory.set('a', { value: 1 });
    inventory.set('b', { value: 2 });
    inventory.set('a', { value: 3 });
    inventory.set('c', { value: 4 });

    assert.equal(inventory.has('a'), false);
    assert.equal(inventory.has('b'), true);
    assert.equal(inventory.has('c'), true);
    assert.deepEqual(inventory.metadata(), { retained: 2, evicted: 1, truncated: true });
});
