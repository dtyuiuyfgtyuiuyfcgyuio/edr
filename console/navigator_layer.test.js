'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { buildNavigatorLayer, extractTechniques, LAYER_VERSION } = require('./navigator_layer');

function rule(id, mitreAttack) {
    return { id, severity: 'high', action: 'alert', mitre_attack: mitreAttack, mitre_tactic: ['Execution'] };
}

test('buildNavigatorLayer emits a structurally valid Navigator 4.5 layer for a synthetic catalog', () => {
    const doc = { comment: 'synthetic', rules: [
        rule('EDR-A', ['T1059.001', 'T1059']),
        rule('EDR-B', ['T1218.011']),
    ] };

    const layer = buildNavigatorLayer(doc);

    for (const key of ['name', 'versions', 'domain', 'description', 'filters', 'layout', 'gradient', 'legendItems', 'techniques']) {
        assert.ok(key in layer, `layer must carry ${key}`);
    }
    assert.ok(!('tactic' in layer), 'tactic key must be omitted');
    assert.equal(LAYER_VERSION, '4.5');
    assert.deepEqual(layer.versions, { attack: '15', navigator: '5.1', layer: '4.5' });
    assert.equal(layer.domain, 'enterprise-attack');
    assert.equal(layer.name, 'EDR rule coverage');
    assert.equal(typeof layer.description, 'string');
    assert.deepEqual(layer.filters, { platforms: ['Windows'] });
    assert.deepEqual(layer.layout, {
        layout: 'side', aggregateFunction: 'average',
        showID: true, showName: true, showAggregateScores: false, countUnscored: false,
    });
    assert.deepEqual(layer.gradient.colors, ['#fff3b0', '#e05263']);
    assert.equal(layer.legendItems.length, 1);
    assert.match(layer.legendItems[0].label, /number of deployed/);
    assert.equal(layer.techniques.map(entry => entry.techniqueID).join(','),
        'T1059,T1059.001,T1218.011'); /* sorted ascending, dotted ids verbatim */
    for (const entry of layer.techniques) {
        assert.equal(Object.keys(entry).join(','), 'techniqueID,score');
        assert.ok(Number.isInteger(entry.score) && entry.score >= 1);
    }
    assert.equal(layer.techniques[0].score, 1); /* T1059.001 and T1059 are distinct techniques */
});

test('extractTechniques aggregates across rules, dedupes per rule, normalizes and drops invalid ids', () => {
    const counts = extractTechniques({ rules: [
        rule('R1', ['T1059', 'T1059']),           /* same id twice in one rule counts once */
        rule('R2', ['T1059', 'T1003.001']),       /* aggregation across rules */
        rule('R3', 'T1027'),                      /* single-string form is accepted */
        rule('R4', ['T12', 'T99999', 'foo', '', null, 42]), /* invalid entries ignored */
        rule('R5', ['  t1059.001  ']),            /* trim + uppercase normalization */
        { noTechniques: true },                   /* rule without any technique field */
        rule('R6', []),                           /* present but empty */
    ] });

    assert.equal(counts.get('T1059'), 2);
    assert.equal(counts.get('T1003.001'), 1);
    assert.equal(counts.get('T1027'), 1);
    assert.equal(counts.get('T1059.001'), 1);
    assert.equal(counts.size, 4);
    assert.equal(counts.has('T12'), false);
    assert.equal(counts.has('T99999'), false);
});

test('extractTechniques falls back to alternate technique fields when mitre_attack is absent', () => {
    const counts = extractTechniques({ rules: [
        { id: 'A', attack: ['T1110'] },
        { id: 'B', techniques: ['T1110', 'T1110.002'] },
        { id: 'C', technique: 'T1110.003' },
        { id: 'D', mitre_attack: ['T1110'], attack: ['T1555'] }, /* first present field wins */
    ] });

    assert.equal(counts.get('T1110'), 3); /* rules A, B and D each cover it once */
    assert.equal(counts.get('T1110.002'), 1);
    assert.equal(counts.get('T1110.003'), 1);
    assert.equal(counts.has('T1555'), false); /* never double-counted through fallbacks */
});

test('empty and malformed documents yield empty layers without throwing', () => {
    for (const doc of [{}, { rules: null }, { rules: [] }, { rules: [null, 3, 'x'] }, null]) {
        assert.equal(extractTechniques(doc).size, 0);
        const layer = buildNavigatorLayer(doc);
        assert.deepEqual(layer.techniques, []);
        assert.equal(layer.gradient.minValue, 1);
        assert.equal(layer.gradient.maxValue, 1);
    }
});

test('buildNavigatorLayer derives gradient bounds from rule counts', () => {
    const doc = { rules: [
        rule('R1', ['T1003']), rule('R2', ['T1003']), rule('R3', ['T1003']),
        rule('R4', ['T1005']), rule('R5', ['T1005']),
        rule('R6', ['T1012']),
    ] };

    const layer = buildNavigatorLayer(doc);

    assert.equal(layer.gradient.minValue, 1);
    assert.equal(layer.gradient.maxValue, 3);
    assert.deepEqual(layer.techniques.map(entry => [entry.techniqueID, entry.score]),
        [['T1003', 3], ['T1005', 2], ['T1012', 1]]);
});

test('buildNavigatorLayer honors name, description, platform and gradient options', () => {
    const doc = { rules: [rule('R1', ['T1003']), rule('R2', ['T1003']), rule('R3', ['T1005'])] };

    const layer = buildNavigatorLayer(doc, {
        name: 'Deployed coverage',
        description: 'Custom description',
        platforms: ['Windows', 'Linux'],
        gradient: { low: 1, high: 50 },
    });

    assert.equal(layer.name, 'Deployed coverage');
    assert.equal(layer.description, 'Custom description');
    assert.deepEqual(layer.filters, { platforms: ['Windows', 'Linux'] });
    assert.equal(layer.gradient.minValue, 1);
    assert.equal(layer.gradient.maxValue, 50);

    const defaults = buildNavigatorLayer(doc, 'not-an-object');
    assert.equal(defaults.name, 'EDR rule coverage');
    assert.deepEqual(defaults.filters, { platforms: ['Windows'] });
    assert.equal(defaults.gradient.maxValue, 2); /* data-driven, option ignored */
});

test('buildNavigatorLayer never mutates the input document and is deterministic', () => {
    const doc = { comment: 'synthetic', rules: [
        rule('R1', ['T1059', 't1059']),
        rule('R2', ['T1003.001']),
    ] };
    const snapshot = JSON.stringify(doc);

    const first = buildNavigatorLayer(doc, { name: 'x' });
    const second = buildNavigatorLayer(doc, { name: 'x' });

    assert.equal(JSON.stringify(doc), snapshot);
    assert.deepEqual(first, second);
    assert.equal(first.techniques.find(entry => entry.techniqueID === 'T1059').score, 1);
});
