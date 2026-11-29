'use strict';
const fs = require('node:fs/promises');
const crypto = require('node:crypto');
const { TextDecoder } = require('node:util');
const { captureEventSegments, eventSnapshotStamp } = require('./events_rotation');

function historyError(code, status, message) { return Object.assign(new Error(message), { code, status }); }
// Read retained plain-event files, newest append first. Cursors bind the full
// retained snapshot; ingestion, rotation or restart can explicitly expire one.
async function readEventHistory({ file, keepFiles, key, cursor, limit = 200, maxBytes = 16 * 1024 * 1024, maxScanMs = 1000 }) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000 || !Buffer.isBuffer(key) || key.length < 32 ||
        !Number.isSafeInteger(keepFiles) || keepFiles < 0 || keepFiles > 10 || !Number.isSafeInteger(maxBytes) || maxBytes < 1 ||
        !Number.isSafeInteger(maxScanMs) || maxScanMs < 0)
        throw new TypeError('invalid event history bounds');
    let captured;
    try { captured = await captureEventSegments(file, keepFiles); }
    catch (_) { throw historyError('history_unreadable', 503, 'event history evidence is unreadable'); }
    const { snapshots, gap } = captured;
    if (gap) throw historyError('history_segment_missing', 503, 'retained event history has a segment gap');
    const id = crypto.createHash('sha256').update(JSON.stringify(snapshots.map(row => [row.slot, row.stamp]))).digest('hex');
    const mac = text => crypto.createHmac('sha256', key).update(text).digest('base64url');
    let index = 0, position = snapshots[0]?.bytes || 0, expires = Date.now() + 10 * 60 * 1000;
    if (cursor !== undefined) {
        if (typeof cursor !== 'string' || cursor.length > 512 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(cursor))
            throw historyError('cursor_invalid', 400, 'history cursor is invalid');
        const [text, signature] = cursor.split('.'); const expected = mac(text);
        if (signature.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected)))
            throw historyError('cursor_expired', 409, 'restart history pagination');
        let state;
        try { state = JSON.parse(Buffer.from(text, 'base64url').toString('utf8')); }
        catch (_) { throw historyError('cursor_invalid', 400, 'history cursor is invalid'); }
        if (state.id !== id || !Number.isSafeInteger(state.expires) || state.expires < Date.now())
            throw historyError('cursor_expired', 409, 'retained history snapshot changed or expired');
        index = state.index; position = state.position; expires = state.expires;
        if (!Number.isSafeInteger(index) || index < 0 || index >= snapshots.length ||
            !Number.isSafeInteger(position) || position < 0 || position > snapshots[index].bytes)
            throw historyError('cursor_invalid', 400, 'history cursor is invalid');
    }
    const rows = []; let readBytes = 0, reason = null;
    const decoder = new TextDecoder('utf-8', { fatal: true }); const started = Date.now();
    let resume = position;
    const consume = bytes => {
        if (bytes.length > 2 * 1024 * 1024) throw historyError('history_record_too_large', 503, 'event history record exceeds its budget');
        if (bytes.length && bytes[bytes.length - 1] === 13) bytes = bytes.subarray(0, bytes.length - 1);
        let value;
        try { value = JSON.parse(decoder.decode(bytes)); }
        catch (_) { throw historyError('history_malformed', 503, 'event history contains malformed evidence'); }
        if (!value || typeof value !== 'object' || Array.isArray(value)) throw historyError('history_malformed', 503, 'event history record must be an object');
        rows.push(value);
    };
    while (index < snapshots.length && rows.length < limit && !reason) {
        const snapshot = snapshots[index]; let handle;
        try {
            handle = await fs.open(snapshot.path, 'r');
            if (eventSnapshotStamp(await handle.stat({ bigint: true })) !== snapshot.stamp)
                throw historyError('cursor_expired', 409, 'retained history snapshot changed');
            let carry = Buffer.alloc(0), trimFinalLf = true;
            resume = position;
            while (position > 0 && rows.length < limit) {
                if (readBytes >= maxBytes || Date.now() - started >= maxScanMs) { reason = readBytes >= maxBytes ? 'byte_budget' : 'time_budget'; break; }
                const count = Math.min(64 * 1024, position, maxBytes - readBytes);
                const chunk = Buffer.allocUnsafe(count); const begin = position - count;
                const { bytesRead } = await handle.read(chunk, 0, count, begin);
                if (bytesRead !== count) throw historyError('cursor_expired', 409, 'event history snapshot ended early');
                readBytes += count; position = begin;
                const data = Buffer.concat([chunk, carry]); let end = data.length;
                if (trimFinalLf) {
                    if (!end || data[end - 1] !== 10) throw historyError('history_incomplete_tail', 503, 'event history has an incomplete final record');
                    --end; trimFinalLf = false;
                }
                while (end > 0 && rows.length < limit) {
                    const newline = data.lastIndexOf(10, end - 1);
                    if (newline < 0) break;
                    consume(data.subarray(newline + 1, end));
                    resume = begin + newline + 1; end = newline;
                }
                carry = data.subarray(0, end);
                if (rows.length < limit && carry.length > 2 * 1024 * 1024) throw historyError('history_record_too_large', 503, 'event history record exceeds its budget');
                if (position === 0 && rows.length < limit && carry.length) { consume(carry); resume = 0; carry = Buffer.alloc(0); }
                if (position === 0 && carry.length === 0) resume = 0;
            }
            if (eventSnapshotStamp(await handle.stat({ bigint: true })) !== snapshot.stamp)
                throw historyError('cursor_expired', 409, 'retained history snapshot changed');
            position = resume;
            if (position === 0) { ++index; position = snapshots[index]?.bytes || 0; }
        } catch (error) {
            if (error.status) throw error;
            throw historyError('history_unreadable', 503, 'event history evidence is unreadable');
        } finally { await handle?.close(); }
    }
    for (const snapshot of snapshots) {
        try {
            if (eventSnapshotStamp(await fs.lstat(snapshot.path, { bigint: true })) !== snapshot.stamp)
                throw historyError('cursor_expired', 409, 'retained history snapshot changed');
        } catch (error) { if (error.status) throw error; throw historyError('cursor_expired', 409, 'retained history snapshot changed'); }
    }
    let next = null;
    if (index < snapshots.length && rows.length > 0) {
        const text = Buffer.from(JSON.stringify({ id, index, position, expires })).toString('base64url'); next = `${text}.${mac(text)}`;
    }
    return { events: rows, next_cursor: next, snapshot: { id }, read_bytes: readBytes,
        completeness: { status: reason ? 'partial' : 'retained_window', reason,
            includes_rotated_history: true, oldest_history_may_be_pruned: true } };
}
module.exports = { readEventHistory };
