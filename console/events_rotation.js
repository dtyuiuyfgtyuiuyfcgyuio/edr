'use strict';

/* Bounded rotation for the plain-append events ledger (events.jsonl).
 *
 * Unlike alerts.jsonl / audit.jsonl (hash-chained, never rotated here),
 * events.jsonl carries no per-line integrity chain, so it can be rotated by
 * renaming whole files. Rotation runs synchronously on the ingest append
 * path so on-disk event ordering is preserved.
 *
 * Read-side contract: rotated files (events.jsonl.1 .. events.jsonl.N) are
 * COLD HISTORY. The console's /api/events and /api/export/events serve the
 * in-memory ring (post-rotation window). Retro hunt explicitly captures the
 * configured retained segment set under one shared IO/time/match budget;
 * it reports rotation or gaps instead of claiming a complete history. */

const fs = require('fs');

const MIN_ROTATE_BYTES = 64 * 1024;           /* 64 KiB */
const MAX_ROTATE_BYTES = 1024 * 1024 * 1024;  /* 1024 MiB */
const MAX_KEEP_FILES = 10;
const DEFAULT_ROTATE_BYTES = 64 * 1024 * 1024; /* 64 MiB */
const DEFAULT_KEEP_FILES = 2;

function parseIntegerEnv(value) {
    if (typeof value !== 'string' || value.trim() === '') return undefined;
    const text = value.trim();
    if (!/^\d+$/.test(text)) return null; /* present but not a plain integer */
    return Number.parseInt(text, 10);
}

/* Parse the events-rotation knobs from the environment.
 *
 *   EDR_EVENTS_ROTATE_BYTES  absent  -> rotation enabled at 64 MiB
 *                            "0"     -> rotation explicitly disabled
 *                            integer in [64 KiB, 1024 MiB] -> threshold
 *                            anything else -> RangeError (misconfiguration
 *                            must be loud, never a silent default)
 *   EDR_EVENTS_ROTATE_KEEP   absent  -> keep 2 rotated files
 *                            integer in [1, 10] -> chain depth
 *                            anything else -> RangeError (validated even
 *                            when rotation is disabled)
 *
 * An empty/whitespace-only value is treated as absent (the common shape of
 * "unset" in deployment tooling). The returned object always carries all
 * three fields so callers only need to check `enabled`. */
function parseRotationConfig(env) {
    const source = env || {};
    const maxBytesRaw = parseIntegerEnv(source.EDR_EVENTS_ROTATE_BYTES);
    const keepFiles = parseIntegerEnv(source.EDR_EVENTS_ROTATE_KEEP);
    if (keepFiles === null || (keepFiles !== undefined && (keepFiles < 1 || keepFiles > MAX_KEEP_FILES))) {
        throw new RangeError(
            `EDR_EVENTS_ROTATE_KEEP must be an integer between 1 and ${MAX_KEEP_FILES}, got `
            + JSON.stringify(source.EDR_EVENTS_ROTATE_KEEP),
        );
    }
    let enabled = true;
    let maxBytes = DEFAULT_ROTATE_BYTES;
    if (maxBytesRaw === null) {
        throw new RangeError(
            `EDR_EVENTS_ROTATE_BYTES must be "0" (disable) or an integer between `
            + `${MIN_ROTATE_BYTES} and ${MAX_ROTATE_BYTES} bytes, got `
            + JSON.stringify(source.EDR_EVENTS_ROTATE_BYTES),
        );
    }
    if (maxBytesRaw !== undefined) {
        if (maxBytesRaw === 0) {
            enabled = false;
        } else if (maxBytesRaw < MIN_ROTATE_BYTES || maxBytesRaw > MAX_ROTATE_BYTES) {
            throw new RangeError(
                `EDR_EVENTS_ROTATE_BYTES must be "0" (disable) or an integer between `
                + `${MIN_ROTATE_BYTES} and ${MAX_ROTATE_BYTES} bytes, got ${maxBytesRaw}`,
            );
        } else {
            maxBytes = maxBytesRaw;
        }
    }
    return { enabled, maxBytes, keepFiles: keepFiles === undefined ? DEFAULT_KEEP_FILES : keepFiles };
}

/* Rotate the active events ledger when it has reached the configured size.
 *
 * Algorithm (shift-first, so the active file is only renamed after the rest
 * of the chain has moved): unlink events.jsonl.N (oldest, ENOENT tolerated),
 * rename events.jsonl.N-1 -> .N, ..., .1 -> .2, then events.jsonl -> .1.
 * Only slots 1..keepFiles are managed; anything beyond the window is left
 * untouched. ENOENT on any shift source is tolerated (a hole in the chain
 * from an earlier crash just shifts through). Any other fs error (EBUSY,
 * EACCES, EPERM, ...) is NOT thrown: the function returns
 * { rotated: false, reason: '<code>' } and the caller keeps appending to
 * the still-active file. Crash-safety is best effort: a failure mid-shift
 * can leave the chain missing its tail (documented, acceptable); the active
 * file itself is never lost because its rename is the last step.
 *
 * Returns { rotated: boolean, reason?: string, bytes?: number } where
 * `bytes` is the pre-rotation active-file size, provided for the caller's
 * one-line rotation log. */
function rotateEventsFileIfNeeded({ eventsPath, config, fsMod = fs }) {
    if (!config || !config.enabled) return { rotated: false };
    let size;
    try {
        size = fsMod.statSync(eventsPath).size;
    } catch (error) {
        if (error && error.code === 'ENOENT') return { rotated: false };
        return { rotated: false, reason: (error && error.code) || 'EUNKNOWN' };
    }
    if (size < config.maxBytes) return { rotated: false };

    try {
        fsMod.unlinkSync(`${eventsPath}.${config.keepFiles}`);
    } catch (error) {
        if (!error || error.code !== 'ENOENT') {
            return { rotated: false, reason: (error && error.code) || 'EUNKNOWN' };
        }
    }
    for (let slot = config.keepFiles; slot >= 2; slot -= 1) {
        try {
            fsMod.renameSync(`${eventsPath}.${slot - 1}`, `${eventsPath}.${slot}`);
        } catch (error) {
            if (error && error.code === 'ENOENT') continue; /* hole in the chain */
            return { rotated: false, reason: (error && error.code) || 'EUNKNOWN' };
        }
    }
    try {
        fsMod.renameSync(eventsPath, `${eventsPath}.1`);
    } catch (error) {
        /* Shift already happened but the active file stays in place, so
         * appends remain safe; retry happens on a later append. */
        return { rotated: false, reason: (error && error.code) || 'EUNKNOWN' };
    }
    return { rotated: true, bytes: size };
}

const eventSnapshotStamp = stat => [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].join(':');
async function captureEventSegments(eventsPath, keepFiles) {
    const snapshots = []; let gap = false, missingSeen = false;
    for (let slot = 0; slot <= keepFiles; ++slot) {
        const file = slot ? `${eventsPath}.${slot}` : eventsPath;
        try {
            const stat = await fs.promises.lstat(file, { bigint: true });
            if (!stat.isFile() || stat.isSymbolicLink() || stat.size > BigInt(Number.MAX_SAFE_INTEGER)) {
                const error = new Error('event history segment is not a regular addressable file');
                error.code = 'ERR_HUNT_NOT_FILE'; throw error;
            }
            if (missingSeen) gap = true;
            snapshots.push({ path: file, stamp: eventSnapshotStamp(stat), bytes: Number(stat.size), slot });
        } catch (error) { if (error.code !== 'ENOENT') throw error; missingSeen = true; }
    }
    return { snapshots, gap };
}
module.exports = { rotateEventsFileIfNeeded, parseRotationConfig, captureEventSegments, eventSnapshotStamp };
