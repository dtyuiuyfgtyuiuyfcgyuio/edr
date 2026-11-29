'use strict';

/* Retrospective IOC hunt for the console side.
 *
 * Pure module (no Express imports): parses a bounded admin-supplied IOC set
 * and stream-scans the historical events ledger (events.jsonl) for matches.
 * The native threat intel detector only sees future events; this module lets
 * an analyst sweep already-recorded telemetry. Every dimension is bounded:
 * IOC count, scanned bytes (line-aligned), wall-clock deadline, match cap,
 * per-line size, and the per-event JSON walk depth/key budget. A missing
 * input file is not an error - it yields a zero-result hunt with
 * stopped_reason 'missing_file'. Results never contain absolute server
 * paths (basename only) and never throw on malformed lines.
 */

const crypto = require('crypto');
const fs = require('fs');
const fsPromises = require('node:fs/promises');
const path = require('path');

const MAX_IOCS = 500;
const MAX_LINE_BYTES = 2 * 1024 * 1024;
const MAX_WALK_DEPTH = 6;
const MAX_WALK_KEYS = 512;
const MAX_TEXT_CHARS = 128;
const DOMAIN_MAX_LENGTH = 253;
const DOMAIN_LABEL_MAX = 63;
const DEFAULT_MAX_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_SCAN_MS = 10000;
const DEFAULT_MAX_MATCHES = 500;

/* Event keys whose string values are treated as IOC candidates. Matched
 * case-insensitively anywhere inside the bounded JSON walk. */
const TARGET_KEYS = new Set(['dst_ip', 'src_ip', 'ip', 'domain', 'query', 'host', 'sha256']);
const IOC_TYPES = new Set(['sha256', 'domain', 'ipv4', 'ipv6', 'cidr4', 'cidr6']);

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/* Strict dotted-quad parser: exactly four decimal octets, no leading zeros
 * (avoids octal ambiguity), 0-255. Returns [o1, o2, o3, o4] or null. */
function parseIpv4(text) {
  if (typeof text !== 'string') return null;
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!match) return null;
  const octets = [];
  for (let index = 1; index < match.length; index += 1) {
    const group = match[index];
    if (group.length > 1 && group[0] === '0') return null;
    const octet = Number(group);
    if (octet > 255) return null;
    octets.push(octet);
  }
  return octets;
}

function ipv4ToUint32(octets) {
  return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
}

function uint32ToIpv4(value) {
  return `${(value >>> 24) & 255}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`;
}

/* Prefix-length text: decimal digits, no leading zeros, within [0, max]. */
function parsePrefix(text, max) {
  if (typeof text !== 'string' || !/^(0|[1-9][0-9]*)$/.test(text)) return null;
  const parsed = Number(text);
  if (parsed > max) return null;
  return parsed;
}

function prefix4Mask(prefix) {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

function prefix6Mask(prefix) {
  const mask = new Uint8Array(16);
  const fullBytes = Math.floor(prefix / 8);
  for (let index = 0; index < fullBytes; index += 1) mask[index] = 0xff;
  const remainder = prefix % 8;
  if (remainder > 0) mask[fullBytes] = (0xff << (8 - remainder)) & 0xff;
  return mask;
}

/* Parse one IPv6 text form into 16 bytes, or null when invalid. Supports
 * '::' compression (at most once) and an embedded IPv4 dotted-quad tail
 * ('::ffff:1.2.3.4'). Zone indices ('%eth0') are rejected. Groups of 1-4
 * hex digits; the result is binary so exact and CIDR comparisons are
 * canonical regardless of the textual spelling used in the event. */
function ipv6ToBytes(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 64) return null;
  const text = value.toLowerCase();
  if (text.includes('%')) return null;
  const compressionCount = (text.match(/::/g) || []).length;
  if (compressionCount > 1) return null;
  let leftText = text;
  let rightText = null;
  if (compressionCount === 1) {
    const splitAt = text.indexOf('::');
    leftText = text.slice(0, splitAt);
    rightText = text.slice(splitAt + 2);
  }
  const left = expandV6Groups(leftText);
  if (!left) return null;
  const right = rightText === null ? [] : expandV6Groups(rightText);
  if (!right) return null;
  const total = left.length + right.length;
  let groups;
  if (compressionCount === 1) {
    if (total > 7) return null; /* '::' must stand for at least one group */
    groups = [...left, ...new Array(8 - total).fill(0), ...right];
  } else if (total === 8) {
    groups = left;
  } else {
    return null;
  }
  const bytes = new Uint8Array(16);
  for (let index = 0; index < 8; index += 1) {
    bytes[index * 2] = (groups[index] >>> 8) & 0xff;
    bytes[index * 2 + 1] = groups[index] & 0xff;
  }
  return bytes;
}

/* Expand one colon-separated side of an IPv6 address (never containing '::')
 * into numeric 16-bit groups. An empty side (adjacent to '::') is valid. */
function expandV6Groups(text) {
  if (text === '') return [];
  const groups = [];
  const parts = text.split(':');
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];
    if (part === '') return null; /* stray empty group: ':x', 'x:', ':::' */
    if (part.includes('.')) {
      /* Embedded IPv4 tail must be the final group of its side. */
      if (index !== parts.length - 1) return null;
      const octets = parseIpv4(part);
      if (!octets) return null;
      groups.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      continue;
    }
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    groups.push(parseInt(part, 16));
  }
  return groups;
}

/* RFC 5952-style lowercase compressed text (hex groups only; IPv4-mapped
 * addresses are rendered in pure hex form so two spellings of the same
 * address always normalize to one string). */
function canonicalIpv6(bytes) {
  const groups = [];
  for (let index = 0; index < 8; index += 1) {
    groups.push(((bytes[index * 2] << 8) | bytes[index * 2 + 1]).toString(16));
  }
  let bestStart = -1;
  let bestLength = 0;
  let currentStart = -1;
  let currentLength = 0;
  for (let index = 0; index < 8; index += 1) {
    if (groups[index] !== '0') {
      currentStart = -1;
      currentLength = 0;
      continue;
    }
    if (currentStart === -1) {
      currentStart = index;
      currentLength = 1;
    } else {
      currentLength += 1;
    }
    /* Strictly longer wins, so ties keep the leftmost run (RFC 5952). */
    if (currentLength > bestLength) {
      bestLength = currentLength;
      bestStart = currentStart;
    }
  }
  if (bestLength < 2) return groups.join(':');
  const head = groups.slice(0, bestStart).join(':');
  const tail = groups.slice(bestStart + bestLength).join(':');
  return `${head}::${tail}`;
}

function bytesToHexKey(bytes) {
  let key = '';
  for (let index = 0; index < bytes.length; index += 1) {
    key += bytes[index].toString(16).padStart(2, '0');
  }
  return key;
}

function parseCidr4(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('/');
  if (parts.length !== 2) return null;
  const octets = parseIpv4(parts[0]);
  if (!octets) return null;
  const prefix = parsePrefix(parts[1], 32);
  if (prefix === null) return null;
  const mask = prefix4Mask(prefix);
  return { network: (ipv4ToUint32(octets) & mask) >>> 0, prefix };
}

function parseCidr6(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('/');
  if (parts.length !== 2) return null;
  const bytes = ipv6ToBytes(parts[0]);
  if (!bytes) return null;
  const prefix = parsePrefix(parts[1], 128);
  if (prefix === null) return null;
  const mask = prefix6Mask(prefix);
  const network = new Uint8Array(16);
  for (let index = 0; index < 16; index += 1) network[index] = bytes[index] & mask[index];
  return { network, prefix };
}

function normalizeIoc(type, value, index) {
  switch (type) {
    case 'sha256':
      if (!/^[0-9a-f]{64}$/i.test(value)) {
        throw new TypeError(`IOC at index ${index}: sha256 value must be exactly 64 hexadecimal characters`);
      }
      return { type, value: value.toLowerCase() };
    case 'domain': {
      const domain = value.toLowerCase();
      if (/\s/.test(domain)) {
        throw new TypeError(`IOC at index ${index}: domain value must not contain whitespace`);
      }
      if (domain.length > DOMAIN_MAX_LENGTH) {
        throw new RangeError(`IOC at index ${index}: domain exceeds ${DOMAIN_MAX_LENGTH} characters`);
      }
      for (const label of domain.split('.')) {
        if (label === '') {
          throw new TypeError(`IOC at index ${index}: domain has an empty label`);
        }
        if (label.length > DOMAIN_LABEL_MAX) {
          throw new RangeError(`IOC at index ${index}: domain label exceeds ${DOMAIN_LABEL_MAX} characters`);
        }
        if (!/^[a-z0-9_-]+$/.test(label)) {
          throw new TypeError(`IOC at index ${index}: domain label "${label}" contains characters outside [a-z0-9_-]`);
        }
      }
      return { type, value: domain };
    }
    case 'ipv4': {
      const octets = parseIpv4(value);
      if (!octets) {
        throw new TypeError(`IOC at index ${index}: "${value}" is not a valid IPv4 address`);
      }
      return { type, value: octets.join('.') };
    }
    case 'ipv6': {
      const bytes = ipv6ToBytes(value);
      if (!bytes) {
        throw new TypeError(`IOC at index ${index}: "${value}" is not a valid IPv6 address`);
      }
      return { type, value: canonicalIpv6(bytes) };
    }
    case 'cidr4': {
      const parsed = parseCidr4(value);
      if (!parsed) {
        throw new TypeError(`IOC at index ${index}: "${value}" is not a valid IPv4 CIDR (expected <ipv4>/<prefix 0-32>, prefix without leading zeros)`);
      }
      /* Host bits are normalized to zero: 203.0.113.77/24 -> 203.0.113.0/24. */
      return { type, value: `${uint32ToIpv4(parsed.network)}/${parsed.prefix}` };
    }
    case 'cidr6': {
      const parsed = parseCidr6(value);
      if (!parsed) {
        throw new TypeError(`IOC at index ${index}: "${value}" is not a valid IPv6 CIDR (expected <ipv6>/<prefix 0-128>, prefix without leading zeros)`);
      }
      return { type, value: `${canonicalIpv6(parsed.network)}/${parsed.prefix}` };
    }
    default:
      throw new TypeError(`IOC at index ${index}: unsupported type "${type}" (expected one of ${[...IOC_TYPES].join(', ')})`);
  }
}

/* Parse and normalize an IOC set. Accepts either an array of {type, value}
 * objects or an {iocs: [...]} wrapper. Rejects anything invalid with
 * TypeError (wrong shape/format) or RangeError (size/length/prefix/duplicate)
 * carrying an actionable message. Returns [{id: 'ioc-N', type, value}] with
 * values canonicalized (sha256/domains lowercased, IPs in canonical form,
 * CIDR host bits zeroed) and duplicates after normalization rejected. */
function parseIocSet(input) {
  let list;
  if (Array.isArray(input)) list = input;
  else if (isObject(input) && Array.isArray(input.iocs)) list = input.iocs;
  else throw new TypeError('IOC set must be an array of {type, value} objects or an object with an iocs array');
  if (list.length > MAX_IOCS) {
    throw new RangeError(`IOC set contains ${list.length} entries; the maximum is ${MAX_IOCS}`);
  }
  const normalized = [];
  const seen = new Set();
  for (let index = 0; index < list.length; index += 1) {
    const item = list[index];
    if (!isObject(item)) {
      throw new TypeError(`IOC at index ${index} must be an object with string type and value fields`);
    }
    if (typeof item.type !== 'string' || item.type === '') {
      throw new TypeError(`IOC at index ${index} is missing a string type field`);
    }
    if (typeof item.value !== 'string' || item.value === '') {
      throw new TypeError(`IOC of type ${item.type} at index ${index} is missing a string value field`);
    }
    const entry = normalizeIoc(item.type.trim().toLowerCase(), item.value, index);
    const dedupeKey = `${entry.type}:${entry.value}`;
    if (seen.has(dedupeKey)) {
      throw new RangeError(`IOC set contains a duplicate after normalization: ${entry.type} ${entry.value}`);
    }
    seen.add(dedupeKey);
    normalized.push({ id: `ioc-${index + 1}`, type: entry.type, value: entry.value });
  }
  return normalized;
}

/* Pre-compile the IOC set into lookup tables so each event candidate costs
 * O(1) map lookups plus one pass over the distinct CIDR prefix lengths. */
function buildMatchers(iocs) {
  if (!Array.isArray(iocs)) {
    throw new TypeError('iocs must be an array of normalized {id, type, value} entries');
  }
  const matchers = {
    iocCount: iocs.length,
    sha256: new Map(),
    domain: new Map(),
    ipv4: new Map(),
    ipv6: new Map(),
    cidr4ByPrefix: new Map(),
    cidr6ByPrefix: new Map(),
  };
  for (const ioc of iocs) {
    if (!isObject(ioc) || typeof ioc.id !== 'string' || typeof ioc.type !== 'string' || typeof ioc.value !== 'string') {
      throw new TypeError('each IOC must be an object with string id, type and value fields');
    }
    switch (ioc.type) {
      case 'sha256':
        matchers.sha256.set(ioc.value, ioc);
        break;
      case 'domain':
        matchers.domain.set(ioc.value, ioc);
        break;
      case 'ipv4':
        matchers.ipv4.set(ioc.value, ioc);
        break;
      case 'ipv6': {
        const bytes = ipv6ToBytes(ioc.value);
        if (!bytes) throw new TypeError(`IOC ${ioc.id} has a malformed normalized ipv6 value`);
        matchers.ipv6.set(bytesToHexKey(bytes), ioc);
        break;
      }
      case 'cidr4': {
        const parsed = parseCidr4(ioc.value);
        if (!parsed) throw new TypeError(`IOC ${ioc.id} has a malformed normalized cidr4 value`);
        let byNetwork = matchers.cidr4ByPrefix.get(parsed.prefix);
        if (!byNetwork) {
          byNetwork = new Map();
          matchers.cidr4ByPrefix.set(parsed.prefix, byNetwork);
        }
        byNetwork.set(parsed.network, ioc);
        break;
      }
      case 'cidr6': {
        const parsed = parseCidr6(ioc.value);
        if (!parsed) throw new TypeError(`IOC ${ioc.id} has a malformed normalized cidr6 value`);
        let byNetwork = matchers.cidr6ByPrefix.get(parsed.prefix);
        if (!byNetwork) {
          byNetwork = new Map();
          matchers.cidr6ByPrefix.set(parsed.prefix, byNetwork);
        }
        byNetwork.set(bytesToHexKey(parsed.network), ioc);
        break;
      }
      default:
        throw new TypeError(`IOC ${ioc.id} has unsupported type "${ioc.type}"`);
    }
  }
  return matchers;
}

/* Bounded JSON walk: collects string values whose key matches TARGET_KEYS
 * case-insensitively. Budgets: at most MAX_WALK_KEYS keys visited and
 * objects descended at most MAX_WALK_DEPTH levels below the event root.
 * String values under a matched key are always collected regardless of
 * depth; only further object descent is depth-limited. Arrays under a
 * matched key contribute their string elements. */
function collectCandidates(node, depth, walk) {
  if (walk.visited >= MAX_WALK_KEYS) return;
  if (node === null || typeof node !== 'object') return;
  for (const key of Object.keys(node)) {
    if (walk.visited >= MAX_WALK_KEYS) return;
    walk.visited += 1;
    const value = node[key];
    const keyMatches = TARGET_KEYS.has(key.toLowerCase());
    if (typeof value === 'string') {
      if (keyMatches) walk.values.push(value);
      continue;
    }
    if (value === null || typeof value !== 'object') continue;
    if (Array.isArray(value)) {
      if (!keyMatches) {
        if (depth < MAX_WALK_DEPTH) collectCandidates(value, depth + 1, walk);
        continue;
      }
      for (const element of value) {
        if (walk.visited >= MAX_WALK_KEYS) return;
        walk.visited += 1;
        if (typeof element === 'string') walk.values.push(element);
      }
      continue;
    }
    if (depth >= MAX_WALK_DEPTH) continue;
    collectCandidates(value, depth + 1, walk);
  }
}

/* Keep match-record text fields bounded: strings capped, scalars kept,
 * objects/arrays dropped (a raw event.type object could smuggle megabytes
 * of matched-line content into the response). */
function pickTextField(value) {
  if (value === undefined || value === null) return null;
  if (typeof value === 'string') return value.slice(0, MAX_TEXT_CHARS);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  return null;
}

function matchLine(event, matchers, lineNumber) {
  if (event === null || typeof event !== 'object') return [];
  const walk = { visited: 0, values: [] };
  collectCandidates(event, 0, walk);
  if (!walk.values.length) return [];
  /* One match record per (IOC, line); the first sample value wins. */
  const found = new Map();
  const remember = (ioc, sample) => {
    if (!found.has(ioc.id)) found.set(ioc.id, { ioc, sample });
  };
  for (const raw of walk.values) {
    if (raw.length === 64) {
      const shaHit = matchers.sha256.get(raw.toLowerCase());
      if (shaHit) remember(shaHit, raw);
    }
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw)) {
      const octets = parseIpv4(raw);
      if (octets) {
        const address = ipv4ToUint32(octets);
        const exact = matchers.ipv4.get(raw);
        if (exact) remember(exact, raw);
        for (const [prefix, byNetwork] of matchers.cidr4ByPrefix) {
          const contained = byNetwork.get((address & prefix4Mask(prefix)) >>> 0);
          if (contained) remember(contained, raw);
        }
      }
    }
    if (raw.includes(':')) {
      const bytes = ipv6ToBytes(raw);
      if (bytes) {
        const exact = matchers.ipv6.get(bytesToHexKey(bytes));
        if (exact) remember(exact, raw);
        for (const [prefix, byNetwork] of matchers.cidr6ByPrefix) {
          const mask = prefix6Mask(prefix);
          const masked = new Uint8Array(16);
          for (let index = 0; index < 16; index += 1) masked[index] = bytes[index] & mask[index];
          const contained = byNetwork.get(bytesToHexKey(masked));
          if (contained) remember(contained, raw);
        }
      }
    }
    /* Domain IOCs match the value exactly or as a parent domain: walk the
     * label-boundary suffixes ('a.b.evil.com' -> 'b.evil.com' -> 'evil.com'). */
    let name = raw.toLowerCase();
    if (name.length <= DOMAIN_MAX_LENGTH) {
      for (;;) {
        const domainHit = matchers.domain.get(name);
        if (domainHit) remember(domainHit, raw);
        const dot = name.indexOf('.');
        if (dot === -1) break;
        name = name.slice(dot + 1);
      }
    }
  }
  return [...found.values()].map(({ ioc, sample }) => ({
    ioc_id: ioc.id,
    ioc_type: ioc.type,
    ioc_value: ioc.value,
    line_number: lineNumber,
    event_type: pickTextField(event.type),
    timestamp: pickTextField(event.timestamp),
    endpoint_id: pickTextField(event.endpoint_id),
    sample: sample.slice(0, MAX_TEXT_CHARS),
  }));
}

/* Stream-scan the events ledger against a normalized IOC set.
 *
 * Bounds (all enforced while scanning):
 * - maxBytes: at most this many bytes are consumed, always on a line
 *   boundary. A line that would push the total past the cap is left
 *   unscanned and the hunt stops with stopped_reason 'byte_cap'. Line
 *   bytes include the original CRLF/LF bytes. read_bytes counts actual IO,
 *   while scanned_bytes counts complete records processed within the cap.
 * - maxScanMs: wall-clock deadline, checked before each line; 0 stops
 *   before the first line, which keeps timeout behavior deterministic.
 * - maxMatches: stop early once reached (stopped_reason 'match_cap').
 * - Lines longer than 2 MiB (or failing JSON.parse) count as scanned and
 *   malformed but are never parsed or matched.
 * A missing/unreadable/non-regular events file yields a zero result with
 * stopped_reason 'missing_file' instead of an error. Mid-stream I/O errors
 * after a successful open propagate to the caller. */
async function runRetroHunt(options = {}) {
  const {
    eventsPath,
    iocs,
    maxBytes = DEFAULT_MAX_BYTES,
    maxScanMs = DEFAULT_MAX_SCAN_MS,
    maxMatches = DEFAULT_MAX_MATCHES,
    signal,
  } = options || {};
  if (typeof eventsPath !== 'string' || eventsPath === '') {
    throw new TypeError('eventsPath must be a non-empty string');
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new RangeError('maxBytes must be a safe integer >= 1');
  }
  if (!Number.isSafeInteger(maxScanMs) || maxScanMs < 0) {
    throw new RangeError('maxScanMs must be a safe integer >= 0');
  }
  if (!Number.isSafeInteger(maxMatches) || maxMatches < 1) {
    throw new RangeError('maxMatches must be a safe integer >= 1');
  }
  const matchers = buildMatchers(iocs);

  const huntId = `hunt-${crypto.randomUUID()}`;
  const startedAt = new Date().toISOString();
  const buildResult = () => ({
    hunt_id: huntId,
    started_at: startedAt,
    finished_at: null,
    events_file: path.basename(eventsPath),
    ioc_count: matchers.iocCount,
    scanned_lines: 0,
    scanned_bytes: 0,
    read_bytes: 0,
    malformed_lines: 0,
    matched_lines: 0,
    truncated: false,
    stopped_reason: null,
    matches: [],
  });

  try {
    const stat = await fsPromises.stat(eventsPath);
    if (!stat.isFile()) {
      const error = new Error('events ledger is not a regular file');
      error.code = 'ERR_HUNT_NOT_FILE';
      throw error;
    }
  } catch (error) {
    if (error.code === 'ENOENT')
      return { ...buildResult(), finished_at: new Date().toISOString(), stopped_reason: 'missing_file' };
    throw error;
  }

  const result = buildResult();
  const matches = [];
  let truncated = false;
  let stoppedReason = null;
  const startedMs = Date.now();
  let linesSinceYield = 0;
  const stop = reason => {
    truncated = true;
    if (!stoppedReason) stoppedReason = reason;
  };
  if (signal?.aborted || maxScanMs === 0) {
    stop(signal?.aborted ? 'cancelled' : 'timeout');
    return { ...result, finished_at: new Date().toISOString(), truncated, stopped_reason: stoppedReason };
  }
  /* end is inclusive: at most one byte beyond the budget is read to
   * distinguish exact EOF from truncation. Node owns IO/cancellation;
   * framing retains at most one bounded record, never readline's full line. */
  const stream = fs.createReadStream(eventsPath, {
    highWaterMark: 64 * 1024,
    end: Math.min(maxBytes, Number.MAX_SAFE_INTEGER - 1),
  });
  const cancel = () => { stop('cancelled'); stream.destroy(); };
  signal?.addEventListener('abort', cancel, { once: true });
  const timer = setTimeout(() => { stop('timeout'); stream.destroy(); }, maxScanMs);
  let delivered = 0;
  let lineBytes = 0;
  let parts = [];
  let oversized = false;
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const append = part => {
    lineBytes += part.length;
    if (lineBytes > MAX_LINE_BYTES + 1) { oversized = true; parts = []; }
    else if (!oversized && part.length) parts.push(part);
  };
  const consume = terminatorBytes => {
    result.scanned_bytes += lineBytes + terminatorBytes;
    result.scanned_lines += 1;
    let event;
    try {
      if (oversized) throw new Error('oversized record');
      let bytes = Buffer.concat(parts, lineBytes);
      if (bytes.at(-1) === 0x0d) bytes = bytes.subarray(0, bytes.length - 1);
      if (bytes.length > MAX_LINE_BYTES) throw new Error('oversized record');
      event = JSON.parse(decoder.decode(bytes));
    } catch (_) { result.malformed_lines += 1; }
    if (event !== undefined) {
      const records = matchLine(event, matchers, result.scanned_lines);
      if (records.length) {
        matches.push(...records);
        result.matched_lines += 1;
        if (matches.length >= maxMatches) stop('match_cap');
      }
    }
    parts = []; lineBytes = 0; oversized = false;
  };
  try {
    for await (const chunk of stream) {
      if (stoppedReason) break;
      if (Date.now() - startedMs >= maxScanMs) {
        stop('timeout');
        break;
      }
      const usable = Math.min(chunk.length, maxBytes - delivered);
      let cursor = 0;
      while (cursor < usable && !stoppedReason) {
        const newline = chunk.indexOf(0x0a, cursor);
        const end = newline >= 0 && newline < usable ? newline : usable;
        append(chunk.subarray(cursor, end));
        cursor = end;
        if (end < usable) {
          consume(1);
          cursor += 1;
          if (++linesSinceYield >= 4096) {
            linesSinceYield = 0;
            await new Promise(resolve => setImmediate(resolve));
            if (Date.now() - startedMs >= maxScanMs) stop('timeout');
          }
        }
      }
      delivered += usable;
      if (chunk.length > usable && !stoppedReason) stop('byte_cap');
      if (stoppedReason) break;
    }
    if (!stoppedReason && lineBytes)
      stop(delivered >= maxBytes ? 'byte_cap' : 'truncated_tail');
  } catch (error) {
    if (!stoppedReason) throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', cancel);
    if (!stream.closed) await new Promise(resolve => {
      stream.once('close', resolve);
      stream.destroy();
    });
    result.read_bytes = stream.bytesRead;
  }
  result.finished_at = new Date().toISOString();
  result.truncated = truncated;
  result.stopped_reason = stoppedReason;
  result.matches = matches.slice(0, maxMatches);
  return result;
}

/* Capture the configured retained window before scanning, then check the
 * named files again before returning any claim of completeness. Appends and
 * renames are reported as snapshot changes rather than mixing histories. */
async function runRetroHuntWindow(options = {}) {
  const { eventsPath, keepFiles = 2 } = options;
  if (typeof eventsPath !== 'string' || !eventsPath)
    throw new TypeError('eventsPath must be a non-empty string');
  if (!Number.isSafeInteger(keepFiles) || keepFiles < 0 || keepFiles > 10)
    throw new RangeError('keepFiles must be an integer between 0 and 10');
  for (const [name, value, minimum] of [
    ['maxBytes', options.maxBytes ?? DEFAULT_MAX_BYTES, 1],
    ['maxScanMs', options.maxScanMs ?? DEFAULT_MAX_SCAN_MS, 0],
    ['maxMatches', options.maxMatches ?? DEFAULT_MAX_MATCHES, 1],
  ]) if (!Number.isSafeInteger(value) || value < minimum)
    throw new RangeError(`${name} must be a safe integer >= ${minimum}`);
  const { captureEventSegments, eventSnapshotStamp: stamp } = require('./events_rotation');
  const { snapshots, gap } = await captureEventSegments(eventsPath, keepFiles);
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxScanMs = options.maxScanMs ?? DEFAULT_MAX_SCAN_MS;
  const maxMatches = options.maxMatches ?? DEFAULT_MAX_MATCHES;
  // Keep argument validation identical even when no files currently exist.
  if (!snapshots.length) {
    const empty = await runRetroHunt(options);
    return { ...empty, segments: [], completeness: { status: 'partial', reason: 'missing_file' } };
  }
  const started = Date.now();
  let result;
  let readBytes = 0;
  let scannedBytes = 0;
  let scannedLines = 0;
  let malformed = 0;
  let matched = 0;
  const matches = [];
  const segments = [];
  for (const snapshot of snapshots) {
    const remaining = maxBytes - readBytes;
    if (remaining <= 0 || matches.length >= maxMatches) {
      result.truncated = true;
      result.stopped_reason = remaining <= 0 ? 'byte_cap' : 'match_cap';
      break;
    }
    const part = await runRetroHunt({ ...options,
      eventsPath: snapshot.path,
      maxBytes: remaining,
      maxScanMs: Math.max(0, maxScanMs - (Date.now() - started)),
      maxMatches: maxMatches - matches.length,
    });
    if (!result) result = { ...part, events_file: path.basename(eventsPath) };
    readBytes += part.read_bytes;
    scannedBytes += part.scanned_bytes;
    scannedLines += part.scanned_lines;
    malformed += part.malformed_lines;
    matched += part.matched_lines;
    matches.push(...part.matches.map(record => ({ ...record, events_file: path.basename(snapshot.path) })));
    segments.push({ file: path.basename(snapshot.path), bytes: snapshot.bytes,
      read_bytes: part.read_bytes, scanned_bytes: part.scanned_bytes,
      stopped_reason: part.stopped_reason });
    if (part.truncated || part.stopped_reason === 'missing_file') {
      result.truncated = true;
      result.stopped_reason = part.stopped_reason;
      break;
    }
  }
  let changed = false;
  for (const snapshot of snapshots) {
    try { if (stamp(await fsPromises.lstat(snapshot.path, { bigint: true })) !== snapshot.stamp) changed = true; }
    catch (error) { if (error.code === 'ENOENT') changed = true; else throw error; }
  }
  const reason = changed ? 'snapshot_changed' : gap ? 'missing_segment' : result.stopped_reason;
  if (reason) { result.truncated = true; result.stopped_reason = reason; }
  return { ...result, read_bytes: readBytes, scanned_bytes: scannedBytes,
    scanned_lines: scannedLines, malformed_lines: malformed, matched_lines: matched,
    matches, segments, finished_at: new Date().toISOString(),
    completeness: { status: reason ? 'partial' : 'complete', reason: reason || null,
      range: 'configured_retained_window' } };
}

module.exports = {
  MAX_IOCS,
  parseIocSet,
  ipv6ToBytes,
  runRetroHunt,
  runRetroHuntWindow,
};
