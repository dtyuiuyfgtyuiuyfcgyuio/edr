/* Remote triage panel — operator UI for the native read-only triage actions.
 *
 * Backend contract (console/server.js routes around the triageRoute factory;
 * the native side lives in user/response_triage.cpp):
 *  - POST /api/response/triage/processes  auth admin, body {maxResults?}
 *        -> {ok, status:'ok', count, truncated, processes:[
 *             {pid, create_time_100ns, parent_pid, image_path, signature?}]}
 *    The per-entry `signature` field appears only when the agent was asked
 *    to include it; this panel tolerates its absence (older binaries).
 *  - POST /api/response/triage/connections auth admin, body {maxResults?}
 *        -> {ok, status:'ok', count, truncated, connections:[
 *             {proto, local, remote, state, pid}]}
 *  - POST /api/response/triage/file auth admin, body {path, sha256?, patterns?}
 *        -> {ok, status:'ok', size_bytes, created_100ns, modified_100ns,
 *            sha256_hex, hash_matched?, pattern_hits?, pattern_scan_failed?}
 *        or 502 with a native status: not_found | access_denied | directory |
 *        file_too_large | reparse_rejected | invalid_path.
 *  All three are read-only on the endpoint; they execute in both dry-run and
 *  real agent modes and never mutate state except the response audit ledger.
 *
 * Patterns textarea syntax: one hex string per line, 1..8 entries, each an
 * even-length 2..128 hex string (1..64 bytes). Client-side validation rejects
 * anything else before a request is sent; the server re-validates.
 *
 * All API strings are rendered through the page's escapeHtml; tables render
 * at most ROW_RENDER_LIMIT rows. Pure helpers are exported under a guarded
 * module.exports so node:test can exercise them without a DOM.
 */
(function () {
    'use strict';

    const ROW_RENDER_LIMIT = 200;
    const MAX_PATTERNS = 8;
    const SIGNATURE_INFO = {
        trusted: { label: 'trusted', color: '#3fb950' },
        unsigned: { label: 'unsigned', color: '#f85149' },
        untrusted: { label: 'untrusted', color: '#f85149' },
        revoked: { label: 'revoked', color: '#f85149' },
        expired: { label: 'expired', color: '#d29922' },
        unknown: { label: 'unknown', color: '#d29922' },
        not_checked: { label: 'not checked', color: '#8b949e' },
    };
    const FILE_STATUS_MESSAGES = {
        not_found: 'file not found',
        access_denied: 'access denied to the file',
        directory: 'path is a directory',
        file_too_large: 'file exceeds the 64 MiB read-only limit',
        reparse_rejected: 'symlink/junction refused (reparse point)',
        invalid_path: 'path must be an absolute local drive path',
        hash_failed: 'hashing failed on the agent side',
    };

    function element(id) { return document.getElementById(id); }

    function setStatus(id, text, ok) {
        const node = element(id);
        if (!node) return;
        node.textContent = text;
        node.style.color = ok === true ? '#3fb950' : (ok === false ? '#f85149' : '#8b949e');
    }

    function apiErrorMessage(data, fallback) {
        const message = data && (data.error || data.message);
        return message ? message : fallback;
    }

    /* ---- Pure helpers (exported for node:test) ---- */

    /* Patterns textarea -> {patterns, errors}. Empty lines are skipped; a
     * blank textarea means "no patterns" (empty array, no errors). */
    function parsePatternLines(text) {
        const patterns = [];
        const errors = [];
        String(text || '').split(/\r?\n/).forEach((raw, index) => {
            const line = raw.trim();
            if (!line) return;
            if (patterns.length >= MAX_PATTERNS) {
                errors.push(`line ${index + 1}: at most ${MAX_PATTERNS} patterns are allowed`);
                return;
            }
            if (line.length % 2 !== 0 || line.length < 2 || line.length > 128 ||
                !/^[0-9a-fA-F]+$/.test(line)) {
                errors.push(`line ${index + 1}: expected an even-length hex string of 2..128 characters`);
                return;
            }
            patterns.push(line.toLowerCase());
        });
        return { patterns, errors };
    }

    function signatureInfo(status) {
        return SIGNATURE_INFO[status] ||
            { label: String(status ?? ''), color: '#8b949e' };
    }

    function fileStatusMessage(status) {
        return FILE_STATUS_MESSAGES[status] || String(status ?? 'unknown status');
    }

    /* FILETIME 100ns (1601 epoch, decimal string) -> local ISO-ish string;
     * invalid input yields ''. */
    function filetime100nsToDate(value) {
        if (!/^\d{1,19}$/.test(String(value ?? ''))) return '';
        const ms = Number(BigInt(value) / 10000n) - 11644473600000;
        if (!Number.isFinite(ms) || ms < -62135596800000 || ms > 253402300799000)
            return '';
        return new Date(ms).toLocaleString();
    }

    /* ---- Fetch wiring ---- */

    async function callTriage(path, options, statusId) {
        if (!adminApiKey) {
            setStatus(statusId, 'Admin API key required (memory only) — enter it above or in Response -> Admin API key', false);
            return null;
        }
        const response = await request(path, options, adminApiKey);
        const data = await response.json().catch(() => ({}));
        if (response.status === 401) {
            setStatus(statusId, 'admin auth required', false);
            return null;
        }
        if (response.status === 503) {
            setStatus(statusId,
                data.status === 'not_ready'
                    ? 'response channel not enabled on the agent (EDR_RESPONSE_CHANNEL_ENABLE)'
                    : `native unavailable (${apiErrorMessage(data, data.status || 'unavailable')})`,
                false);
            return null;
        }
        if (!response.ok) {
            /* 502 carries the native status (e.g. triage_file rejections). */
            setStatus(statusId, `request failed: ${apiErrorMessage(data, data.status || `HTTP ${response.status}`)}`, false);
            return data && data.status ? data : null;
        }
        return data;
    }

    /* Processes/connections are GET routes with query parameters; the file
     * check is a POST with a JSON body. */
    function getTriage(path, statusId) {
        return callTriage(path, { method: 'GET' }, statusId);
    }

    function postTriage(path, body, statusId) {
        return callTriage(path, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        }, statusId);
    }

    function parseMaxResults(inputId, fallback, max) {
        const node = element(inputId);
        if (!node || !node.value) return fallback;
        const value = Number(node.value);
        if (!Number.isInteger(value) || value < 1 || value > max) return fallback;
        return value;
    }

    /* ---- Processes panel ---- */

    async function runProcesses() {
        const button = element('remoteTriageProcessesRun');
        setStatus('remoteTriageProcessesStatus', 'Querying agent...');
        if (button) button.disabled = true;
        try {
            /* Signature enrichment is opt-in (bounded WinVerifyTrust budget
             * on the agent); the table renders badges when present. */
            const maxResults = parseMaxResults('remoteTriageProcessesMax', 100, 200);
            const data = await getTriage(
                `/api/response/triage/processes?include_signature=true&max_results=${maxResults}`,
                'remoteTriageProcessesStatus');
            if (!data) return;
            if (data.ok !== true) {
                setStatus('remoteTriageProcessesStatus',
                    `native status: ${fileStatusMessage(data.status)}`, false);
                return;
            }
            renderProcesses(data);
            setStatus('remoteTriageProcessesStatus',
                `${data.count ?? 0} process(es)${data.truncated ? ' (list truncated)' : ''}`, true);
        } catch (error) {
            setStatus('remoteTriageProcessesStatus', `failed: ${error.message}`, false);
        } finally {
            if (button) button.disabled = false;
        }
    }

    function renderProcesses(data) {
        const tbody = element('remoteTriageProcesses');
        if (!tbody) return;
        const rows = Array.isArray(data.processes) ? data.processes : [];
        const withSignature = rows.some(row => row && typeof row.signature === 'string');
        const head = element('remoteTriageProcessesHead');
        if (head) {
            head.innerHTML = `<tr><th>PID</th><th>Created</th><th>Parent</th><th>Image</th>${withSignature ? '<th>Signature</th>' : ''}</tr>`;
        }
        if (!rows.length) {
            tbody.innerHTML = `<tr><td colspan="${withSignature ? 5 : 4}" class="muted">No processes returned</td></tr>`;
            return;
        }
        const shown = rows.slice(0, ROW_RENDER_LIMIT);
        const note = element('remoteTriageProcessesNote');
        if (note) {
            note.textContent = rows.length > shown.length
                ? `showing ${shown.length} of ${rows.length}` : '';
        }
        tbody.innerHTML = shown.map(row => {
            const signatureCell = withSignature
                ? (typeof row.signature === 'string'
                    ? `<td><span style="color:${signatureInfo(row.signature).color}">${escapeHtml(signatureInfo(row.signature).label)}</span></td>`
                    : '<td class="muted">—</td>')
                : '';
            return `<tr>
                <td>${escapeHtml(String(row.pid ?? ''))}</td>
                <td class="muted">${escapeHtml(filetime100nsToDate(row.create_time_100ns) || String(row.create_time_100ns ?? ''))}</td>
                <td>${escapeHtml(String(row.parent_pid ?? ''))}</td>
                <td class="rule" title="${escapeHtml(row.image_path ?? '')}">${escapeHtml(row.image_path || '(unavailable)')}</td>
                ${signatureCell}
            </tr>`;
        }).join('');
    }

    /* ---- Connections panel ---- */

    async function runConnections() {
        const button = element('remoteTriageConnectionsRun');
        setStatus('remoteTriageConnectionsStatus', 'Querying agent...');
        if (button) button.disabled = true;
        try {
            const maxResults = parseMaxResults('remoteTriageConnectionsMax', 256, 512);
            const data = await getTriage(
                `/api/response/triage/connections?max_results=${maxResults}`,
                'remoteTriageConnectionsStatus');
            if (!data) return;
            if (data.ok !== true) {
                setStatus('remoteTriageConnectionsStatus',
                    `native status: ${fileStatusMessage(data.status)}`, false);
                return;
            }
            renderConnections(data);
            setStatus('remoteTriageConnectionsStatus',
                `${data.count ?? 0} connection(s)${data.truncated ? ' (list truncated)' : ''}`, true);
        } catch (error) {
            setStatus('remoteTriageConnectionsStatus', `failed: ${error.message}`, false);
        } finally {
            if (button) button.disabled = false;
        }
    }

    function renderConnections(data) {
        const tbody = element('remoteTriageConnections');
        if (!tbody) return;
        const rows = Array.isArray(data.connections) ? data.connections : [];
        if (!rows.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="muted">No connections returned</td></tr>';
            return;
        }
        const shown = rows.slice(0, ROW_RENDER_LIMIT);
        const note = element('remoteTriageConnectionsNote');
        if (note) {
            note.textContent = rows.length > shown.length
                ? `showing ${shown.length} of ${rows.length}` : '';
        }
        tbody.innerHTML = shown.map(row => `<tr>
            <td>${escapeHtml(String(row.proto ?? ''))}</td>
            <td class="rule">${escapeHtml(row.local ?? '')}</td>
            <td class="rule">${escapeHtml(row.remote ?? '—')}</td>
            <td>${escapeHtml(row.state ?? '')}</td>
            <td>${escapeHtml(String(row.pid ?? ''))}</td>
        </tr>`).join('');
    }

    /* ---- File check panel ---- */

    async function runFileCheck() {
        const button = element('remoteTriageFileRun');
        const pathInput = element('remoteTriageFilePath');
        const shaInput = element('remoteTriageFileSha');
        const path = pathInput ? pathInput.value.trim() : '';
        const sha = shaInput ? shaInput.value.trim() : '';
        const parsed = parsePatternLines(element('remoteTriageFilePatterns')
            ? element('remoteTriageFilePatterns').value : '');
        if (parsed.errors.length) {
            setStatus('remoteTriageFileStatus', `patterns: ${parsed.errors[0]}`, false);
            return;
        }
        if (!path) {
            setStatus('remoteTriageFileStatus', 'path is required', false);
            return;
        }
        if (sha && !/^[a-f0-9]{64}$/i.test(sha)) {
            setStatus('remoteTriageFileStatus', 'sha256 must be 64 hex characters', false);
            return;
        }
        setStatus('remoteTriageFileStatus', 'Querying agent...');
        if (button) button.disabled = true;
        try {
            const body = { path };
            if (sha) body.sha256 = sha.toLowerCase();
            if (parsed.patterns.length) body.patterns = parsed.patterns;
            const data = await postTriage('/api/response/triage/file', body,
                'remoteTriageFileStatus');
            if (!data) return;
            renderFileResult(data);
            if (data.ok === true) {
                setStatus('remoteTriageFileStatus', 'file facts retrieved', true);
            } else {
                setStatus('remoteTriageFileStatus',
                    `native status: ${fileStatusMessage(data.status)}`, false);
            }
        } catch (error) {
            setStatus('remoteTriageFileStatus', `failed: ${error.message}`, false);
        } finally {
            if (button) button.disabled = false;
        }
    }

    function renderFileResult(data) {
        const host = element('remoteTriageFileResult');
        if (!host) return;
        if (data.ok !== true) {
            host.innerHTML = `<div class="muted">No file facts — ${escapeHtml(fileStatusMessage(data.status))}</div>`;
            return;
        }
        const fields = [
            ['Size', `${data.size_bytes ?? 0} bytes`],
            ['Created', filetime100nsToDate(data.created_100ns) || String(data.created_100ns ?? '')],
            ['Modified', filetime100nsToDate(data.modified_100ns) || String(data.modified_100ns ?? '')],
            ['SHA-256', data.sha256_hex ?? ''],
        ];
        let extra = '';
        if (typeof data.hash_matched === 'boolean') {
            extra += `<div class="field"><label>Expected hash</label><div style="color:${data.hash_matched ? '#3fb950' : '#f85149'}">${data.hash_matched ? 'match' : 'MISMATCH'}</div></div>`;
        }
        if (Array.isArray(data.pattern_hits) && data.pattern_hits.length) {
            const hits = data.pattern_hits.map(hit =>
                `#${escapeHtml(String(hit.index ?? ''))} ×${escapeHtml(String(hit.hits ?? ''))}`).join(', ');
            extra += `<div class="field"><label>Pattern hits</label><div>${hits}</div></div>`;
        } else if (data.pattern_scan_failed === true) {
            extra += '<div class="field"><label>Pattern scan</label><div style="color:#d29922">failed on the agent side (hash facts above remain valid)</div></div>';
        }
        host.innerHTML = fields.map(([label, value]) =>
            `<div class="field"><label>${escapeHtml(label)}</label><div class="rule" style="word-break:break-all">${escapeHtml(String(value ?? ''))}</div></div>`).join('') + extra;
    }

    /* ---- DOM wiring (browser only) ---- */

    if (typeof document !== 'undefined' && document.getElementById) {
        const processesButton = element('remoteTriageProcessesRun');
        if (processesButton) processesButton.addEventListener('click', runProcesses);
        const connectionsButton = element('remoteTriageConnectionsRun');
        if (connectionsButton) connectionsButton.addEventListener('click', runConnections);
        const fileButton = element('remoteTriageFileRun');
        if (fileButton) fileButton.addEventListener('click', runFileCheck);
    }

    /* Guarded export for node:test (no DOM required for the helpers). */
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = {
            parsePatternLines,
            signatureInfo,
            fileStatusMessage,
            filetime100nsToDate,
        };
    }
})();
