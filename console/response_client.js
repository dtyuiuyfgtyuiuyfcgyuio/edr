'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const {
    DELETE_FILE_NATIVE_STATUSES,
    ISOLATE_NATIVE_STATUSES,
    QUARANTINE_NATIVE_STATUSES,
    RESTORE_QUARANTINE_NATIVE_STATUSES,
    RESUME_NATIVE_STATUSES,
    SUSPEND_NATIVE_STATUSES,
    TERMINATE_NATIVE_STATUSES,
    TRIAGE_CONNECTIONS_NATIVE_STATUSES,
    TRIAGE_FILE_NATIVE_STATUSES,
    TRIAGE_PROCESSES_NATIVE_STATUSES,
    UNISOLATE_NATIVE_STATUSES,
} = require('./response_statuses');
const fatalUtf8 = new TextDecoder('utf-8', { fatal: true });

const MAX_PAYLOAD = 16 * 1024;
const FILETIME_EPOCH = 116444736000000000n;
const MAX_UINT64 = 0xffffffffffffffffn;
const TRIAGE_TCP_STATES = new Set([
    'closed', 'listen', 'syn_sent', 'syn_rcvd', 'established', 'fin_wait1',
    'fin_wait2', 'close_wait', 'closing', 'last_ack', 'time_wait',
    'delete_tcb', 'unknown',
]);

function isTriageEndpoint(value) {
    if (typeof value !== 'string') return false;
    const ipv6 = /^\[([0-9a-f:.]+)\]:(\d{1,5})$/i.exec(value);
    if (ipv6) {
        return net.isIP(ipv6[1]) === 6 && Number(ipv6[2]) <= 65535 &&
            String(Number(ipv6[2])) === ipv6[2];
    }
    const ipv4 = /^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/.exec(value);
    return !!ipv4 && net.isIP(ipv4[1]) === 4 && Number(ipv4[2]) <= 65535 &&
        String(Number(ipv4[2])) === ipv4[2];
}

function isUint64Decimal(value) {
    return typeof value === 'string' && /^(0|[1-9]\d{0,19})$/.test(value) &&
        BigInt(value) <= MAX_UINT64;
}

function dispatchedResponseError(message, requestId) {
    const error = new Error(message);
    error.dispatched = true;
    error.requestId = requestId;
    return error;
}

function nowFiletime() {
    return (BigInt(Date.now()) * 10000n + FILETIME_EPOCH).toString();
}

function readCommandKey(file) {
    if (!file) throw new Error('response command key file is not configured');
    const encoded = fs.readFileSync(file, 'utf8').trim();
    if (!encoded || !/^[A-Za-z0-9+/]*={0,2}$/.test(encoded) || encoded.length % 4 !== 0)
        throw new Error('response command key is not valid base64');
    const key = Buffer.from(encoded, 'base64');
    if (key.length < 32 || key.length > 4096)
        throw new Error('response command key must contain 32..4096 bytes');
    return key;
}

function frame(payload, key) {
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    if (!body.length || body.length > MAX_PAYLOAD) throw new Error('response payload is oversized');
    const result = Buffer.allocUnsafe(4 + body.length + 32);
    result.writeUInt32LE(body.length, 0);
    body.copy(result, 4);
    crypto.createHmac('sha256', key).update(body).digest().copy(result, 4 + body.length);
    return result;
}

function parseFrame(data, key) {
    if (data.length < 36) throw new Error('response frame is truncated');
    const size = data.readUInt32LE(0);
    if (!size || size > MAX_PAYLOAD || data.length !== 4 + size + 32)
        throw new Error('response frame length is invalid');
    const body = data.subarray(4, 4 + size);
    const actual = data.subarray(4 + size);
    const expected = crypto.createHmac('sha256', key).update(body).digest();
    if (!crypto.timingSafeEqual(actual, expected)) throw new Error('response authentication failed');
    return JSON.parse(fatalUtf8.decode(body));
}

function modeContract(expectedMode) {
    if (expectedMode !== 'dry_run' && expectedMode !== 'real')
        throw new Error('response action requires an explicit expected mode');
    return { version: 2, expected_mode: expectedMode };
}

class ResponseClient {
    constructor({ pipeName = '\\\\.\\pipe\\edr-response-v1', keyFile, timeoutMs = 5000 } = {}) {
        this.pipeName = pipeName;
        this.key = readCommandKey(keyFile);
        this.timeoutMs = timeoutMs;
    }

    request(payload) {
        const requestFrame = frame(payload, this.key);
        return new Promise((resolve, reject) => {
            const socket = net.createConnection(this.pipeName);
            const chunks = [];
            let total = 0;
            let settled = false;
            let dispatched = false;
            const finish = (error, value) => {
                if (settled) return;
                settled = true;
                socket.destroy();
                if (error) {
                    error.dispatched = dispatched;
                    if (dispatched) error.requestId = payload.requestId;
                    reject(error);
                } else if (payload.version === 2 && value?.requestId === payload.requestId &&
                    value.ok === false && value.status === 'mode_mismatch' && value.executed === false) {
                    const mismatch = new Error('native response mode changed before execution');
                    mismatch.code = 'EDR_RESPONSE_MODE_MISMATCH';
                    mismatch.dispatched = false;
                    mismatch.requestId = payload.requestId;
                    reject(mismatch);
                } else resolve(value);
            };
            socket.setTimeout(this.timeoutMs, () => finish(new Error('response channel timed out')));
            socket.on('connect', () => {
                dispatched = true;
                socket.end(requestFrame);
            });
            socket.on('data', chunk => {
                total += chunk.length;
                if (total > MAX_PAYLOAD + 36) return finish(new Error('response frame is oversized'));
                chunks.push(chunk);
                if (total >= 4) {
                    const data = Buffer.concat(chunks, total);
                    const expected = 4 + data.readUInt32LE(0) + 32;
                    if (expected > MAX_PAYLOAD + 36) return finish(new Error('response frame length is invalid'));
                    if (total === expected) {
                        try { finish(null, parseFrame(data, this.key)); }
                        catch (error) { finish(error); }
                    } else if (total > expected) finish(new Error('response frame has trailing data'));
                }
            });
            socket.on('error', error => finish(error));
            socket.on('end', () => {
                if (!settled) finish(new Error('response channel closed before a complete response'));
            });
        });
    }

    async readiness() {
        const requestId = crypto.randomUUID();
        const result = await this.request({
            version: 1, requestId, timestamp: nowFiletime(), action: 'readiness',
        });
        if (!result || result.ok !== true || result.requestId !== requestId ||
            result.status !== 'ready' || !['dry_run', 'real'].includes(result.effective_mode))
            throw new Error('native response readiness was invalid');
        if (result.audit !== undefined) {
            const audit = result.audit;
            const storageState = audit?.storage_state;
            const storageStates = ['ready', 'warning', 'quota_exhausted',
                'manifest_exhausted', 'failed', 'unavailable'];
            const storageBlocked = storageState !== undefined &&
                !['ready', 'warning'].includes(storageState);
            if (!audit || typeof audit !== 'object' || Array.isArray(audit) ||
                typeof audit.available !== 'boolean' ||
                typeof audit.pending !== 'boolean' ||
                typeof audit.writable !== 'boolean' ||
                (storageState !== undefined && !storageStates.includes(storageState)) ||
                audit.writable !== (audit.available && !audit.pending && !storageBlocked))
                throw new Error('native response audit state was invalid');
            for (const field of ['storage_total_bytes', 'storage_quota_bytes', 'manifest_bytes']) {
                const value = audit[field];
                if (value !== undefined && (typeof value !== 'string' ||
                    !/^(0|[1-9][0-9]{0,19})$/.test(value) || BigInt(value) > 18446744073709551615n))
                    throw new Error('native response audit state was invalid');
            }
        }
        if (result.capabilities !== undefined) {
            const capabilities = result.capabilities;
            if (!capabilities || typeof capabilities !== 'object' || Array.isArray(capabilities))
                throw new Error('native response capabilities were invalid');
            for (const name of ['terminate', 'quarantine', 'quarantine_restore',
                'delete_file', 'suspend', 'resume']) {
                if (capabilities[name] !== undefined &&
                    !['dry_run', 'real'].includes(capabilities[name]))
                    throw new Error('native response capabilities were invalid');
            }
            for (const name of ['host_isolation', 'isolation_status']) {
                if (capabilities[name] !== undefined &&
                    !['unavailable', 'real'].includes(capabilities[name]))
                    throw new Error('native response capabilities were invalid');
            }
        }
        return result;
    }

    async terminate({ expectedMode, reason, target, maxTreeSize, suspendBeforeTerminate }) {
        const requestId = crypto.randomUUID();
        const payload = {
            ...modeContract(expectedMode), requestId, timestamp: nowFiletime(), action: 'terminate',
            reason, target: { pid: target.pid, createTime100ns: target.createTime100ns },
        };
        if (maxTreeSize !== undefined) payload.maxTreeSize = maxTreeSize;
        if (suspendBeforeTerminate !== undefined)
            payload.suspendBeforeTerminate = suspendBeforeTerminate;
        const result = await this.request(payload);
        if (!result || result.requestId !== requestId ||
            typeof result.ok !== 'boolean' ||
            !TERMINATE_NATIVE_STATUSES.includes(result.status) ||
            !['dry_run', 'real'].includes(result.effective_mode) ||
            typeof result.termination_requested !== 'boolean' ||
            typeof result.exit_observed !== 'boolean' ||
            !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
            result.win32_error > 0xffffffff)
            throw dispatchedResponseError('native response result was invalid', requestId);
        return result;
    }

    async quarantine({ expectedMode, reason, target }) {
        const requestId = crypto.randomUUID();
        const result = await this.request({
            ...modeContract(expectedMode), requestId, timestamp: nowFiletime(), action: 'quarantine',
            reason, target: { path: target.path, sha256: target.sha256 },
        });
        if (!result || result.requestId !== requestId || typeof result.ok !== 'boolean' ||
            !['dry_run', 'real'].includes(result.effective_mode) ||
            !QUARANTINE_NATIVE_STATUSES.includes(result.status) ||
            typeof result.rolled_back !== 'boolean' ||
            !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
            result.win32_error > 0xffffffff ||
            (result.sha256 !== undefined && !/^[a-f0-9]{64}$/i.test(result.sha256)) ||
            (result.sidecar_sha256 !== undefined &&
                !/^[a-f0-9]{64}$/i.test(result.sidecar_sha256)) ||
            (result.quarantine_path !== undefined && typeof result.quarantine_path !== 'string'))
            throw dispatchedResponseError('native quarantine result was invalid', requestId);
        return result;
    }

    async restoreQuarantine({ expectedMode, reason, sourceRequestId }) {
        if (typeof sourceRequestId !== 'string' ||
            !/^[A-Za-z0-9-]{16,64}$/.test(sourceRequestId) ||
            !sourceRequestId.includes('-'))
            throw new Error('native quarantine restore source request ID was invalid');
        const requestId = crypto.randomUUID();
        const result = await this.request({
            ...modeContract(expectedMode), requestId, timestamp: nowFiletime(),
            action: 'restore_quarantine', reason, sourceRequestId,
        });
        try {
            if (!result || result.requestId !== requestId ||
                result.source_request_id !== sourceRequestId ||
                typeof result.ok !== 'boolean' ||
                !['dry_run', 'real'].includes(result.effective_mode) ||
                !RESTORE_QUARANTINE_NATIVE_STATUSES.includes(result.status) ||
                typeof result.restored !== 'boolean' ||
                typeof result.partial_restore !== 'boolean' ||
                typeof result.audit_written !== 'boolean' ||
                !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
                result.win32_error > 0xffffffff ||
                (result.original_path !== undefined &&
                    typeof result.original_path !== 'string') ||
                (result.quarantine_path !== undefined &&
                    typeof result.quarantine_path !== 'string') ||
                (result.sha256 !== undefined &&
                    !/^[a-f0-9]{64}$/i.test(result.sha256)) ||
                (result.sidecar_sha256 !== undefined &&
                    !/^[a-f0-9]{64}$/i.test(result.sidecar_sha256)))
                throw new Error('native quarantine restore result was invalid');
            if ((result.status === 'restored') !== result.restored ||
                (result.status === 'restored' && result.partial_restore) ||
                (result.ok && (!result.audit_written ||
                    !['restored', 'accepted'].includes(result.status))))
                throw new Error('native quarantine restore result was inconsistent');
            return result;
        } catch (error) {
            /* A complete authenticated reply means the native request was
             * dispatched even when its payload violates the response schema. */
            error.dispatched = true;
            error.requestId = requestId;
            throw error;
        }
    }

    async deleteFile({ expectedMode, reason, target }) {
        const requestId = crypto.randomUUID();
        const result = await this.request({
            ...modeContract(expectedMode), requestId, timestamp: nowFiletime(), action: 'delete_file',
            reason, target: { path: target.path, sha256: target.sha256 },
        });
        if (!result || result.requestId !== requestId ||
            typeof result.ok !== 'boolean' ||
            !['dry_run', 'real'].includes(result.effective_mode) ||
            !DELETE_FILE_NATIVE_STATUSES.includes(result.status) ||
            typeof result.path !== 'string' ||
            typeof result.deleted !== 'boolean' ||
            !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
            result.win32_error > 0xffffffff)
            throw dispatchedResponseError('native delete_file result was invalid', requestId);
        return result;
    }

    async setIsolation({ reason, enable, managementIp, allowedPorts }) {
        const requestId = crypto.randomUUID();
        const result = await this.request({
            version: 1, requestId, timestamp: nowFiletime(), action: 'isolate',
            reason, enable, managementIp, allowedPorts,
        });
        const statuses = enable ? ISOLATE_NATIVE_STATUSES : UNISOLATE_NATIVE_STATUSES;
        if (!result || result.requestId !== requestId || typeof result.ok !== 'boolean' ||
            !statuses.includes(result.status) ||
            (result.error !== undefined && typeof result.error !== 'string'))
            throw dispatchedResponseError('native isolation result was invalid', requestId);
        return result;
    }

    isolate({ reason, managementIp, allowedPorts }) {
        return this.setIsolation({ reason, enable: true, managementIp, allowedPorts });
    }

    unisolate({ reason, managementIp, allowedPorts }) {
        return this.setIsolation({ reason, enable: false, managementIp, allowedPorts });
    }

    async isolationStatus() {
        const requestId = crypto.randomUUID();
        const result = await this.request({
            version: 1, requestId, timestamp: nowFiletime(), action: 'isolation_status',
        });
        if (result && result.requestId === requestId && result.ok === false &&
            result.status === 'state_unknown' && result.isolated === null &&
            typeof result.error === 'string')
            return result;
        if (!result || result.requestId !== requestId || result.ok !== true ||
            result.status !== 'ready' || typeof result.isolated !== 'boolean')
            throw new Error('native isolation status was invalid');
        if (result.isolated) {
            if (typeof result.managementIp !== 'string' ||
                typeof result.allowedPorts !== 'string' ||
                !Number.isSafeInteger(result.isolatedSinceMs) || result.isolatedSinceMs < 0 ||
                !Number.isSafeInteger(result.elapsedMs) || result.elapsedMs < 0)
                throw new Error('native isolation status was invalid');
        }
        return result;
    }

    async suspend({ expectedMode, reason, target }) {
        const requestId = crypto.randomUUID();
        const result = await this.request({
            ...modeContract(expectedMode), requestId, timestamp: nowFiletime(), action: 'suspend',
            reason, target: { pid: target.pid, createTime100ns: target.createTime100ns },
        });
        if (!result || result.requestId !== requestId ||
            typeof result.ok !== 'boolean' ||
            !SUSPEND_NATIVE_STATUSES.includes(result.status) ||
            !['dry_run', 'real'].includes(result.effective_mode) ||
            !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
            result.win32_error > 0xffffffff)
            throw dispatchedResponseError('native suspend result was invalid', requestId);
        return result;
    }

    async resume({ expectedMode, reason, target }) {
        const requestId = crypto.randomUUID();
        const result = await this.request({
            ...modeContract(expectedMode), requestId, timestamp: nowFiletime(), action: 'resume',
            reason, target: { pid: target.pid, createTime100ns: target.createTime100ns },
        });
        if (!result || result.requestId !== requestId ||
            typeof result.ok !== 'boolean' ||
            !RESUME_NATIVE_STATUSES.includes(result.status) ||
            !['dry_run', 'real'].includes(result.effective_mode) ||
            !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
            result.win32_error > 0xffffffff)
            throw dispatchedResponseError('native resume result was invalid', requestId);
        return result;
    }

    /* Read-only triage actions. The native channel executes them in both
     * dry-run and real modes and always reports effective_mode 'real'; they
     * never modify endpoint state. */
    async triageProcesses({ maxResults, includeSignature } = {}) {
        if (includeSignature !== undefined &&
            typeof includeSignature !== 'boolean')
            throw new TypeError('includeSignature must be a boolean');
        const requestId = crypto.randomUUID();
        const payload = {
            version: 1, requestId, timestamp: nowFiletime(),
            action: 'triage_processes',
        };
        if (maxResults !== undefined) payload.max_results = maxResults;
        if (includeSignature === true) payload.include_signature = true;
        const result = await this.request(payload);
        const SIGNATURE_STATUSES = new Set([
            'trusted', 'unsigned', 'untrusted', 'expired', 'revoked',
            'unknown', 'not_checked',
        ]);
        if (!result || result.requestId !== requestId ||
            typeof result.ok !== 'boolean' ||
            result.effective_mode !== 'real' ||
            !TRIAGE_PROCESSES_NATIVE_STATUSES.includes(result.status) ||
            typeof result.audit_written !== 'boolean' ||
            !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
            result.win32_error > 0xffffffff ||
            !Number.isInteger(result.max_results) || result.max_results < 1 ||
            result.max_results > 200 ||
            !Number.isInteger(result.count) || result.count < 0 ||
            result.count > result.max_results ||
            typeof result.truncated !== 'boolean' ||
            !Array.isArray(result.processes) ||
            result.processes.length !== result.count ||
            (result.status === 'ok') !== result.ok ||
            (result.status !== 'ok' &&
                (result.count !== 0 || result.truncated)))
            throw new Error('native triage_processes result was invalid');
        for (const item of result.processes) {
            if (!item || typeof item !== 'object' || Array.isArray(item) ||
                !Number.isInteger(item.pid) || item.pid < 0 ||
                item.pid > 0xffffffff ||
                !isUint64Decimal(item.create_time_100ns) ||
                !Number.isInteger(item.parent_pid) || item.parent_pid < 0 ||
                item.parent_pid > 0xffffffff ||
                typeof item.image_path !== 'string' ||
                Buffer.byteLength(item.image_path, 'utf8') > 4096 ||
                /* Signature: present exactly when requested, from the fixed
                 * native vocabulary. */
                (includeSignature !== true &&
                    item.signature !== undefined) ||
                (includeSignature === true && (
                    typeof item.signature !== 'string' ||
                    !SIGNATURE_STATUSES.has(item.signature))))
                throw new Error('native triage_processes result was invalid');
        }
        return result;
    }

    async triageConnections({ maxResults } = {}) {
        const requestId = crypto.randomUUID();
        const payload = {
            version: 1, requestId, timestamp: nowFiletime(),
            action: 'triage_connections',
        };
        if (maxResults !== undefined) payload.max_results = maxResults;
        const result = await this.request(payload);
        if (!result || result.requestId !== requestId ||
            typeof result.ok !== 'boolean' ||
            result.effective_mode !== 'real' ||
            !TRIAGE_CONNECTIONS_NATIVE_STATUSES.includes(result.status) ||
            typeof result.audit_written !== 'boolean' ||
            !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
            result.win32_error > 0xffffffff ||
            !Number.isInteger(result.max_results) || result.max_results < 1 ||
            result.max_results > 512 ||
            !Number.isInteger(result.count) || result.count < 0 ||
            result.count > result.max_results ||
            typeof result.truncated !== 'boolean' ||
            !Array.isArray(result.connections) ||
            result.connections.length !== result.count ||
            (result.status === 'ok') !== result.ok ||
            (result.status !== 'ok' &&
                (result.count !== 0 || result.truncated)))
            throw new Error('native triage_connections result was invalid');
        for (const item of result.connections) {
            if (!item || typeof item !== 'object' || Array.isArray(item) ||
                (item.proto !== 'tcp' && item.proto !== 'udp') ||
                !isTriageEndpoint(item.local) ||
                !(item.remote === null || isTriageEndpoint(item.remote)) ||
                typeof item.state !== 'string' ||
                (item.proto === 'tcp' && !TRIAGE_TCP_STATES.has(item.state)) ||
                !Number.isInteger(item.pid) || item.pid < 0 ||
                item.pid > 0xffffffff ||
                (item.proto === 'udp' &&
                    (item.remote !== null || item.state !== '')))
                throw new Error('native triage_connections result was invalid');
        }
        return result;
    }

    async triageFile({ path, sha256, patterns } = {}) {
        if (typeof path !== 'string' || !path.length)
            throw new Error('native triage_file path is required');
        if (sha256 !== undefined &&
            (typeof sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(sha256)))
            throw new Error('native triage_file sha256 must be 64 hex characters');
        /* Optional content patterns: 1..8 even-length hex strings of 2..128
         * chars, validated client-side before anything is sent. */
        if (patterns !== undefined) {
            if (!Array.isArray(patterns) || patterns.length < 1 ||
                patterns.length > 8)
                throw new TypeError(
                    'native triage_file patterns must be 1..8 hex strings');
            for (const pattern of patterns) {
                if (typeof pattern !== 'string' ||
                    pattern.length % 2 !== 0 || pattern.length < 2 ||
                    pattern.length > 128 || !/^[0-9a-fA-F]+$/.test(pattern))
                    throw new TypeError(
                        'native triage_file patterns entries must be ' +
                        'even-length hex strings of 2..128 characters');
            }
        }
        const requestId = crypto.randomUUID();
        const target = { path };
        if (sha256 !== undefined) target.sha256 = sha256;
        if (patterns !== undefined)
            target.patterns = patterns.map((p) => p.toLowerCase());
        const result = await this.request({
            version: 1, requestId, timestamp: nowFiletime(),
            action: 'triage_file', target,
        });
        if (!result || result.requestId !== requestId ||
            typeof result.ok !== 'boolean' ||
            result.effective_mode !== 'real' ||
            !TRIAGE_FILE_NATIVE_STATUSES.includes(result.status) ||
            typeof result.audit_written !== 'boolean' ||
            !Number.isInteger(result.win32_error) || result.win32_error < 0 ||
            result.win32_error > 0xffffffff ||
            result.path !== path ||
            ((result.status === 'ok') !== result.ok) ||
            (result.sha256_hex !== undefined &&
                (typeof result.sha256_hex !== 'string' ||
                    !/^[a-f0-9]{64}$/i.test(result.sha256_hex))) ||
            (result.hash_matched !== undefined &&
                typeof result.hash_matched !== 'boolean') ||
            (result.size_bytes !== undefined &&
                (!Number.isSafeInteger(result.size_bytes) ||
                    result.size_bytes < 0 || result.size_bytes > 64 * 1024 * 1024)) ||
            (result.created_100ns !== undefined &&
                !isUint64Decimal(result.created_100ns)) ||
            (result.modified_100ns !== undefined &&
                !isUint64Decimal(result.modified_100ns)) ||
            (result.pattern_scan_failed !== undefined &&
                typeof result.pattern_scan_failed !== 'boolean') ||
            (result.pattern_hits !== undefined && (
                !Array.isArray(result.pattern_hits) ||
                result.pattern_hits.length > 8 ||
                result.pattern_hits.some((hit) => !hit ||
                    !Number.isInteger(hit.index) || hit.index < 0 ||
                    (patterns !== undefined && hit.index >= patterns.length) ||
                    !Number.isInteger(hit.hits) || hit.hits < 1 ||
                    hit.hits > 1000))) ||
            (result.status === 'ok' &&
                (!Number.isSafeInteger(result.size_bytes) ||
                    result.size_bytes < 0 || result.size_bytes > 64 * 1024 * 1024 ||
                    !isUint64Decimal(result.created_100ns) ||
                    !isUint64Decimal(result.modified_100ns) ||
                    typeof result.sha256_hex !== 'string' ||
                    !/^[a-f0-9]{64}$/i.test(result.sha256_hex) ||
                    (sha256 === undefined) !== (result.hash_matched === undefined) ||
                    ((patterns === undefined) !==
                        (result.pattern_hits === undefined &&
                            result.pattern_scan_failed === undefined)))))
            throw new Error('native triage_file result was invalid');
        if (result.status !== 'ok' &&
            (result.sha256_hex !== undefined || result.hash_matched !== undefined ||
                result.size_bytes !== undefined || result.created_100ns !== undefined ||
                result.modified_100ns !== undefined ||
                result.pattern_hits !== undefined ||
                result.pattern_scan_failed !== undefined))
            throw new Error('native triage_file result was inconsistent');
        if (sha256 !== undefined && result.hash_matched !== undefined &&
            result.hash_matched !==
                (result.sha256_hex.toLowerCase() === sha256.toLowerCase()))
            throw new Error('native triage_file result was inconsistent');
        return result;
    }
}

function assertResponseAuditWritable(readiness) {
    if (readiness?.audit?.writable === true) return;
    const error = new Error('native response audit is unavailable or not writable');
    error.code = 'EDR_RESPONSE_AUDIT_UNAVAILABLE';
    error.status = 'audit_failed';
    error.httpStatus = 503;
    throw error;
}

module.exports = {
    MAX_PAYLOAD,
    ResponseClient,
    assertResponseAuditWritable,
    frame,
    nowFiletime,
    parseFrame,
    readCommandKey,
};
