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
  if (typeof parsed.hunt_id !== 'string' || parsed.hunt_id === '') return null;
  if (typeof parsed.events_file === 'string') {
    parsed.events_file = path.basename(parsed.events_file);
  }
  return parsed;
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
    const stat = await descriptor.stat();
    /* A directory (or any non-regular path) is an unexpected condition, not
     * an empty history: on Windows a directory handle reads back as EOF, so
     * it is rejected explicitly here instead. */
    if (!stat.isFile()) {
      throw new Error('retro hunt history path is not a regular file');
    }
    const size = Number(stat.size);
    const bytesToRead = Math.min(size, MAX_TAIL_BYTES);
    const start = size - bytesToRead;
    const buffer = Buffer.allocUnsafe(bytesToRead);
    let total = 0;
    while (total < bytesToRead) {
      const { bytesRead } = await descriptor.read(buffer, total, bytesToRead - total, start + total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    const data = total === buffer.length ? buffer : buffer.subarray(0, total);
    if (!data.length) return { hunts: [] };

    /* Complete-line window: drop the mid-line head when the 512 KiB window
     * starts inside a record, and drop a trailing unterminated fragment
     * (torn append) so only LF-terminated lines are ever parsed. */
    let contentEnd = data.length;
    if (data[contentEnd - 1] !== 0x0a) {
      const lastNewline = data.lastIndexOf(0x0a, contentEnd - 1);
      contentEnd = lastNewline + 1; /* 0 when the window holds no newline */
    }
    let contentStart = 0;
    if (start > 0) {
      const firstNewline = data.indexOf(0x0a, 0);
      if (firstNewline < 0 || firstNewline + 1 > contentEnd) return { hunts: [] };
      contentStart = firstNewline + 1;
    }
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
