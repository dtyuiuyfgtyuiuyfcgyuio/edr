'use strict';

/* MITRE ATT&CK Navigator layer export for the deployed rule catalog.
 *
 * Pure module: consumes a parsed rules.json document ({ rules: [...] }) and
 * builds a Navigator layer JSON object (layer format 4.5) where every
 * technique is scored by the number of deployed detection rules covering it.
 * The catalog stores technique ids in rule.mitre_attack; the alternates
 * `techniques` / `technique` / `attack` are only light fallbacks in case a
 * future catalog switches field names. Sub-technique ids (T1059.001) are kept
 * verbatim — Navigator resolves dotted ids natively, no parent splitting.
 * Both exports are synchronous and never throw on well-formed-but-empty docs.
 */

const LAYER_VERSION = '4.5';
const NAVIGATOR_VERSION = '5.1';
const ATTACK_VERSION = '15';
const DOMAIN = 'enterprise-attack';

const DEFAULT_NAME = 'EDR rule coverage';
const DEFAULT_DESCRIPTION =
    'Number of deployed detection rules covering each MITRE ATT&CK technique (rules.json).';
const DEFAULT_PLATFORMS = ['Windows'];
const DEFAULT_GRADIENT = { low: 1, high: 100 };
const GRADIENT_COLORS = ['#fff3b0', '#e05263'];

/* Rule fields that may carry technique ids, in precedence order. The first
 * field PRESENT on a rule wins (a present-but-empty array stops the search)
 * so one rule can never be counted twice through different fields. */
const TECHNIQUE_FIELDS = ['mitre_attack', 'techniques', 'technique', 'attack'];
/* Technique or sub-technique id: T + exactly 4 digits, optional . + 3 digits.
 * T0000 is structurally valid; padding matters (T1059 yes, T10590/T12 no). */
const TECHNIQUE_PATTERN = /^T\d{4}(\.\d{3})?$/;

/* Normalize one candidate value (' t1059 ' -> 'T1059') and return it only
 * when it is a valid technique or sub-technique id; anything else is dropped. */
function normalizeTechnique(value) {
    if (typeof value !== 'string') return null;
    const candidate = value.trim().toUpperCase();
    return TECHNIQUE_PATTERN.test(candidate) ? candidate : null;
}

/* Technique candidates of one rule: the value of the first present technique
 * field, as an array (a bare string is wrapped). Never returns non-strings
 * for consumers to filter — normalizeTechnique drops them. */
function techniqueCandidates(rule) {
    for (const field of TECHNIQUE_FIELDS) {
        const value = rule[field];
        if (value === undefined || value === null) continue;
        return Array.isArray(value) ? value : [value];
    }
    return [];
}

/* techniqueId -> number of DISTINCT rules covering it. Occurrences are
 * deduplicated per rule (same id listed twice counts once) and aggregated
 * across rules. Invalid or malformed ids are ignored silently; documents
 * without a rules array yield an empty Map. */
function extractTechniques(rulesDoc) {
    const counts = new Map();
    const rules = rulesDoc && typeof rulesDoc === 'object' && Array.isArray(rulesDoc.rules)
        ? rulesDoc.rules : [];
    for (const rule of rules) {
        if (!rule || typeof rule !== 'object') continue;
        const seen = new Set();
        for (const raw of techniqueCandidates(rule)) {
            const technique = normalizeTechnique(raw);
            if (!technique || seen.has(technique)) continue;
            seen.add(technique);
            counts.set(technique, (counts.get(technique) || 0) + 1);
        }
    }
    return counts;
}

/* Build the full Navigator layer. Synchronous, read-only on rulesDoc.
 * options: { name?, description?, gradient?: {low, high}, platforms? }.
 * By default the gradient scale is data-driven (minValue 1, maxValue = max
 * rule count, 1 for an empty layer); a fully formed options.gradient pins
 * minValue/maxValue (missing side filled from DEFAULT_GRADIENT) so exports
 * from different points in time stay visually comparable. */
function buildNavigatorLayer(rulesDoc, options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    const name = typeof opts.name === 'string' ? opts.name : DEFAULT_NAME;
    const description = typeof opts.description === 'string' ? opts.description : DEFAULT_DESCRIPTION;
    const platforms = Array.isArray(opts.platforms)
        ? opts.platforms.filter(entry => typeof entry === 'string') : [];
    if (!platforms.length) platforms.push(...DEFAULT_PLATFORMS);

    const counts = extractTechniques(rulesDoc);
    let minValue = 1;
    let maxValue = 1;
    for (const score of counts.values()) {
        if (score > maxValue) maxValue = score;
    }
    if (opts.gradient && typeof opts.gradient === 'object') {
        const low = Number.isFinite(opts.gradient.low) ? opts.gradient.low : DEFAULT_GRADIENT.low;
        const high = Number.isFinite(opts.gradient.high) ? opts.gradient.high : DEFAULT_GRADIENT.high;
        if (low <= high) {
            minValue = low;
            maxValue = high;
        }
    }

    const techniques = [...counts.entries()]
        .sort((left, right) => (left[0] < right[0] ? -1 : (left[0] > right[0] ? 1 : 0)))
        .map(([techniqueID, score]) => ({ techniqueID, score }));

    return {
        name,
        versions: { attack: ATTACK_VERSION, navigator: NAVIGATOR_VERSION, layer: LAYER_VERSION },
        domain: DOMAIN,
        description,
        filters: { platforms },
        layout: {
            layout: 'side',
            aggregateFunction: 'average',
            showID: true,
            showName: true,
            showAggregateScores: false,
            countUnscored: false,
        },
        gradient: { colors: [...GRADIENT_COLORS], minValue, maxValue },
        legendItems: [{
            label: 'Score = number of deployed detection rules covering the technique',
            color: GRADIENT_COLORS[1],
        }],
        techniques,
    };
}

module.exports = { buildNavigatorLayer, extractTechniques, LAYER_VERSION };
