'use strict';

const { stringify } = require('csv-stringify/sync');

function csvText(value) {
    return String(value ?? '');
}

function stringifyCsv(columns, rows) {
    return stringify(rows, {
        bom: true,
        columns,
        escape_formulas: true,
        header: true,
        quoted: true,
    });
}

module.exports = { csvText, stringifyCsv };
