'use strict';

/* Persisted retro hunt history for the console side.
 *
 * Pure module (no Express imports): reads the tail of the append-only hunt
 * summary ledger (dataDir/retro_hunts.jsonl) so the hunt history survives a
 * console restart. Each ledger line is one hunt summary - the scan result
 * minus its matches array, plus match_count - as appended by the
 * POST /api/hunt/retro route in server.js.
 *
 * Bounds and tolerance mirror the route contract:
 * - At most the last 512 KiB of the file is read; older records are not
 *   visible to this reader.
 * - Only newline-terminated lines are parsed: when the 512 KiB window starts
 *   mid-file the first fragment is the tail of an older line and is
 *   discarded, and a final line without its LF terminator is treated as a
 *   torn append and skipped too.
 * - Malformed lines (bad JSON, non-objects, missing hunt_id) are skipped,
 *   never thrown.
 * - A missing history file is not an error and yields { hunts: [] }; any
 *   other fs error (EACCES, EISDIR, EBUSY, ...) propagates to the caller.
 * - Duplicate hunt_id lines keep the LAST occurrence (the file is append
 *   -only, so the later line is the newer observation of the same hunt).
 * - events_file is re-normalized to its basename: legitimate summaries
 *   already store one, but a hand-edited or foreign line must not leak an
 *   absolute server path through the API.
 */

const fsPromises = require('node:fs/promises');
const path = require('path');

const MAX_TAIL_BYTES = 512 * 1024;
const DEFAULT_LIMIT = 20;

/* Parse one ledger line into a hunt summary, or null when the line must be
 * skipped (malformed JSON, not a plain object, or unusable for the API
 * because it carries no string hunt_id to address it by). */
function parseHuntSummary(line) {
  let parsed;
  try {
    parsed = JSON.parse(line);
  } catch (_) {
    return null;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  if (typeof parsed.hunt_id !== 'string' || parsed.hunt_id.trim() === '' || parsed.hunt_id.length > 64 ||
      /[\u0000-\u001f\u007f]/.test(parsed.hunt_id)) return null;
  const boundedString = (value, max) => typeof value === 'string' && value.length > 0 &&
    value.length <= max && !/[\u0000-\u001f\u007f]/.test(value);
  const timestamp = value => boundedString(value, 32) &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
  const count = value => Number.isSafeInteger(value) && value >= 0;
  const reasons = new Set([null, 'byte_cap', 'timeout', 'match_cap', 'missing_file',
    'missing_segment', 'snapshot_changed', 'truncated_tail', 'cancelled']);
  if (!timestamp(parsed.started_at) || !timestamp(parsed.finished_at) ||
      !boundedString(parsed.events_file, 255) ||
      !count(parsed.ioc_count) || !count(parsed.scanned_lines) || !count(parsed.scanned_bytes) ||
      !count(parsed.malformed_lines) || !count(parsed.matched_lines) || !count(parsed.match_count) ||
      typeof parsed.truncated !== 'boolean' || !reasons.has(parsed.stopped_reason)) return null;
  if (Date.parse(parsed.finished_at) < Date.parse(parsed.started_at)) return null;
  if (parsed.malformed_lines > parsed.scanned_lines || parsed.matched_lines > parsed.scanned_lines ||
      parsed.match_count < parsed.matched_lines ||
      (parsed.stopped_reason === null && parsed.truncated) ||
      (parsed.stopped_reason !== null && !parsed.truncated && parsed.stopped_reason !== 'missing_file')) return null;
  if (parsed.stopped_reason === 'missing_file' &&
      (parsed.scanned_lines !== 0 || parsed.scanned_bytes !== 0 ||
       parsed.malformed_lines !== 0 || parsed.matched_lines !== 0 || parsed.match_count !== 0)) return null;
  const metadata = {};
  if (parsed.read_bytes !== undefined || parsed.segments !== undefined || parsed.completeness !== undefined) {
    if (!count(parsed.read_bytes) || !Array.isArray(parsed.segments) || parsed.segments.length > 11 ||
        !parsed.completeness || !['complete', 'partial'].includes(parsed.completeness.status) ||
        parsed.completeness.range !== 'configured_retained_window' ||
        !reasons.has(parsed.completeness.reason)) return null;
    const segments = [];
    for (const segment of parsed.segments) {
      if (!segment || !/^events\.jsonl(?:\.(?:[1-9]|10))?$/.test(segment.file) ||
          !count(segment.bytes) || !count(segment.read_bytes) || !count(segment.scanned_bytes) ||
          !reasons.has(segment.stopped_reason)) return null;
      segments.push({ file: segment.file, bytes: segment.bytes, read_bytes: segment.read_bytes,
        scanned_bytes: segment.scanned_bytes, stopped_reason: segment.stopped_reason });
    }
    metadata.read_bytes = parsed.read_bytes;
    metadata.segments = segments;
    metadata.completeness = { status: parsed.completeness.status,
      reason: parsed.completeness.reason, range: parsed.completeness.range };
  }
  return {
    hunt_id: parsed.hunt_id,
    started_at: parsed.started_at,
    finished_at: parsed.finished_at,
    events_file: path.basename(parsed.events_file.replace(/\\/g, '/')),
    ioc_count: parsed.ioc_count,
    scanned_lines: parsed.scanned_lines,
    scanned_bytes: parsed.scanned_bytes,
    malformed_lines: parsed.malformed_lines,
    matched_lines: parsed.matched_lines,
    truncated: parsed.truncated,
    stopped_reason: parsed.stopped_reason,
    match_count: parsed.match_count,
    ...metadata,
  };
}

function sameSnapshotStat(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.size === right.size &&
    left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

function changedSnapshotError() {
  const error = new Error('retro hunt history snapshot changed while reading');
  error.code = 'ERR_HUNT_HISTORY_CHANGED';
  return error;
}

/* Read the newest hunt summaries from the persisted ledger, newest-first.
 * Returns { hunts } capped at limit (default 20). */
async function readHuntHistory(options = {}) {
  const { historyPath, limit = DEFAULT_LIMIT } = options || {};
  if (typeof historyPath !== 'string' || historyPath === '') {
    throw new TypeError('historyPath must be a non-empty string');
  }
  if (!Number.isSafeInteger(limit) || limit < 1) {
    throw new RangeError('limit must be a safe integer >= 1');
  }

  let descriptor;
  try {
    descriptor = await fsPromises.open(historyPath, 'r');
  } catch (error) {
    if (error && error.code === 'ENOENT') return { hunts: [] };
    throw error;
  }
  try {
    const stat = await descriptor.stat({ bigint: true });
    /* A directory (or any non-regular path) is an unexpected condition, not
     * an empty history: on Windows a directory handle reads back as EOF, so
     * it is rejected explicitly here instead. */
    if (!stat.isFile()) {
      throw new Error('retro hunt history path is not a regular file');
    }
    const size = Number(stat.size);
    if (!Number.isSafeInteger(size)) throw new RangeError('retro hunt history file is too large');
    const before = stat;
    const bytesToRead = Math.min(size, MAX_TAIL_BYTES);
    const start = size - bytesToRead;
    const buffer = Buffer.allocUnsafe(bytesToRead);
    let total = 0;
    while (total < bytesToRead) {
      const { bytesRead } = await descriptor.read(buffer, total, bytesToRead - total, start + total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    if (total !== bytesToRead) throw changedSnapshotError();
    const data = total === buffer.length ? buffer : buffer.subarray(0, total);

    /* Complete-line window: drop the mid-line head when the 512 KiB window
     * starts inside a record, and drop a trailing unterminated fragment
     * (torn append) so only LF-terminated lines are ever parsed. */
    let contentEnd = data.length;
    if (data[contentEnd - 1] !== 0x0a) {
      const lastNewline = data.lastIndexOf(0x0a, contentEnd - 1);
      contentEnd = lastNewline + 1; /* 0 when the window holds no newline */
    }
    let contentStart = 0;
    if (start > 0 && data.length > 0) {
      const preceding = Buffer.alloc(1);
      const { bytesRead } = await descriptor.read(preceding, 0, 1, start - 1);
      if (bytesRead !== 1) throw changedSnapshotError();
      if (preceding[0] !== 0x0a) {
        const firstNewline = data.indexOf(0x0a, 0);
        contentStart = firstNewline < 0 || firstNewline + 1 > contentEnd
          ? contentEnd : firstNewline + 1;
      }
    }
    const after = await descriptor.stat({ bigint: true });
    let named;
    try { named = await fsPromises.stat(historyPath, { bigint: true }); }
    catch (_) { throw changedSnapshotError(); }
    if (!sameSnapshotStat(before, after) || !sameSnapshotStat(before, named))
      throw changedSnapshotError();
    if (!data.length) return { hunts: [] };
    if (contentStart >= contentEnd) return { hunts: [] };

    const text = data.subarray(contentStart, contentEnd).toString('utf8');
    const lines = text.split('\n');
    /* Walk newest (last line) to oldest; the first occurrence seen from the
     * end is the LAST occurrence in the file, so dedupe-keep-last falls out
     * of the "skip already-seen ids" check. */
    const hunts = [];
    const seen = new Set();
    for (let index = lines.length - 1; index >= 0 && hunts.length < limit; index -= 1) {
      const record = parseHuntSummary(lines[index].replace(/\r$/, ''));
      if (!record || seen.has(record.hunt_id)) continue;
      seen.add(record.hunt_id);
      hunts.push(record);
    }
    return { hunts };
  } finally {
    await descriptor.close();
  }
}

module.exports = {
  MAX_TAIL_BYTES,
  DEFAULT_LIMIT,
  readHuntHistory,
};
