/* Retro hunt console page — operator UI for the retrospective IOC hunt.
 *
 * Backend contract (console/server.js routes; console/retro_hunt.js owns the
 * scan bounds, console/retro_hunt_history.js owns the persisted ledger read):
 *  - POST /api/hunt/retro        auth admin, X-API-Key: adminApiKey (memory only)
 *        body {iocs:[{type,value},...], max_bytes} -> full result incl. matches[]
 *        400 validation (TypeError/RangeError text), 503 {code:'retro_hunt_busy'}
 *        while two hunts are already running, 401 unauthorized.
 *  - GET  /api/hunt/retro        auth read -> {hunts:[summary...]} newest-first,
 *        at most 20 entries, merged from the in-memory ring (source 'memory')
 *        and the persisted retro_hunts.jsonl tail (source 'history', survives
 *        console restarts). Summaries carry match_count and never matches[].
 *  - GET  /api/hunt/retro/:huntId auth read -> full result (source 'memory')
 *        or stored summary only (source 'history') | 404 {error}.
 *  Summary fields: hunt_id, started_at, finished_at, events_file (basename
 *  only), ioc_count, scanned_lines, scanned_bytes, malformed_lines,
 *  matched_lines, truncated, stopped_reason (null | missing_file | byte_cap |
 *  match_cap | timeout), match_count, source.
 *
 * IOC textarea syntax (one per line): optional prefix sha256:/domain:/ip:/
 * cidr4:/cidr6: followed by the value; a bare value defaults to domain: and
 * ip: auto-detects IPv4 vs IPv6. Lines are mapped client-side to the
 * {type,value} entries the API expects; the server re-validates everything.
 *
 * Read-only page: hunting only scans recorded telemetry and never triggers
 * response actions. All API strings are rendered through escapeHtml, and the
 * matches table renders at most MATCHES_RENDER_LIMIT rows.
 */
(function () {
    'use strict';

    const MATCHES_RENDER_LIMIT = 200;
    /* Keep in sync with MAX_IOCS in console/retro_hunt.js (server rejects
     * larger sets with 400; this client-side check saves the round trip). */
    const MAX_IOCS = 500;
    const IOC_PREFIXES = ['sha256', 'domain', 'ip', 'cidr4', 'cidr6'];
    const STOP_REASONS = {
        missing_file: 'no events ledger recorded yet (missing_file)',
        byte_cap: 'stopped at the scan byte limit (byte_cap)',
        match_cap: 'stopped at the match cap (match_cap)',
        timeout: 'stopped at the wall-clock deadline (timeout)',
    };

    let runInFlight = false;
    let runRequestId = 0;
    let historyRequestId = 0;
    let detailRequestId = 0;
    let currentHuntId = '';
    /* Last loaded history rows; the row click handler maps a row index back
     * to its hunt id so no API-derived string ever lands in a DOM attribute. */
    let historyItems = [];

    function element(id) { return document.getElementById(id); }

    function apiErrorMessage(data, fallback) {
        const message = data && (data.error || data.message);
        return message ? message : fallback;
    }

    /* ---- IOC textarea -> {iocs, errors} ---- */
    function parseIocLines(text) {
        const iocs = [];
        const errors = [];
        const lines = String(text || '').split(/\r?\n/);
        lines.forEach((raw, index) => {
            const line = raw.trim();
            if (!line) return;
            let type = 'domain';
            let value = line;
            const colon = line.indexOf(':');
            if (colon > 0) {
                const prefix = line.slice(0, colon).toLowerCase();
                if (IOC_PREFIXES.includes(prefix)) {
                    type = prefix;
                    value = line.slice(colon + 1).trim();
                }
            }
            if (!value) {
                errors.push(`line ${index + 1}: empty value after "${type}:" prefix`);
                return;
            }
            if (type === 'ip') type = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) ? 'ipv4' : 'ipv6';
            if (type === 'domain' || type === 'sha256') value = value.toLowerCase();
            iocs.push({ type, value });
        });
        return { iocs, errors };
    }

    /* ---- Summary / matches / banner rendering ---- */
    function statCard(label, value, valueClass) {
        return `<div class="stat${valueClass ? ` ${valueClass}` : ''}"><div class="num">${escapeHtml(value)}</div><div class="label">${escapeHtml(label)}</div></div>`;
    }
    function mibText(bytes) {
        const value = Number(bytes);
        if (!Number.isFinite(value)) return '0 MiB';
        return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
    }
    function stopReasonText(hunt) {
        if (!hunt.stopped_reason) return 'completed';
        return STOP_REASONS[hunt.stopped_reason] || hunt.stopped_reason;
    }
    function renderBanner(hunt) {
        const banner = element('retroHuntBanner');
        if (!banner) return;
        if (hunt.stopped_reason === 'missing_file') {
            banner.textContent = 'Scan result: no events ledger recorded yet — nothing to sweep (stopped_reason: missing_file).';
            banner.style.display = 'block';
            return;
        }
        if (hunt.truncated || hunt.stopped_reason) {
            banner.textContent = `Scan truncated — ${stopReasonText(hunt)}. Results above the caps were not scanned.`;
            banner.style.display = 'block';
            return;
        }
        banner.style.display = 'none';
        banner.textContent = '';
    }
    function renderSummary(hunt) {
        const stats = element('retroHuntStats');
        if (stats) {
            stats.innerHTML =
                statCard('IOCs', String(hunt.ioc_count ?? 0)) +
                statCard('Scanned lines', String(hunt.scanned_lines ?? 0)) +
                statCard('Scanned', mibText(hunt.scanned_bytes)) +
                statCard('Read', Number.isSafeInteger(hunt.read_bytes) ? mibText(hunt.read_bytes) : 'unknown') +
                statCard('Matched lines', String(hunt.matched_lines ?? 0), hunt.matched_lines ? 'sev-high' : '') +
                statCard('Matches', String(hunt.match_count ?? 0), hunt.match_count ? 'sev-high' : '') +
                statCard('Malformed lines', String(hunt.malformed_lines ?? 0));
        }
        const hint = element('retroHuntDetailHint');
        if (hint) {
            const parts = [hunt.hunt_id ? `hunt ${hunt.hunt_id}` : '', hunt.started_at ? `started ${hunt.started_at}` : '',
                hunt.finished_at ? `finished ${hunt.finished_at}` : '', `status: ${stopReasonText(hunt)}`,
                Array.isArray(hunt.segments) ? `segments: ${hunt.segments.map(s => s.file).join(', ')}` : '',
                hunt.completeness ? `window: ${hunt.completeness.status}` : 'window: unknown'];
            hint.textContent = parts.filter(Boolean).join(' · ');
        }
    }
    function renderMatches(hunt) {
        const body = element('retroHuntMatches');
        const note = element('retroHuntMatchesNote');
        if (!body) return;
        const matches = Array.isArray(hunt.matches) ? hunt.matches : [];
        if (note) {
            note.textContent = matches.length > MATCHES_RENDER_LIMIT
                ? `showing ${MATCHES_RENDER_LIMIT} of ${matches.length} matches`
                : `${matches.length} match(es)`;
        }
        if (!matches.length) {
            body.innerHTML = `<tr><td colspan="7" class="muted">${hunt.source === 'history'
                ? 'Matches are not stored in the persisted summary (history entries are summary-only)'
                : 'No matches'}</td></tr>`;
            return;
        }
        body.innerHTML = matches.slice(0, MATCHES_RENDER_LIMIT).map(record => `<tr>
                <td class="rule">${escapeHtml(record.ioc_id ?? '')}</td>
                <td>${escapeHtml(record.ioc_type ?? '')}</td>
                <td class="rule" title="${escapeHtml(record.ioc_value ?? '')}">${escapeHtml(record.ioc_value ?? '')}</td>
                <td>${escapeHtml(String(record.line_number ?? ''))}</td>
                <td>${escapeHtml(record.event_type ?? '')}</td>
                <td class="muted">${escapeHtml(record.timestamp ?? '')}</td>
                <td class="rule" title="${escapeHtml(record.sample ?? '')}">${escapeHtml(record.sample ?? '')}</td>
            </tr>`).join('');
    }
    function showHunt(hunt) {
        currentHuntId = hunt.hunt_id || '';
        renderBanner(hunt);
        renderSummary(hunt);
        renderMatches(hunt);
    }

    /* ---- Run a hunt (admin) ---- */
    async function runHunt() {
        if (runInFlight) return;
        const status = element('retroHuntStatus');
        const button = element('retroHuntRun');
        const iocText = element('retroHuntIocs');
        const maxBytes = element('retroHuntMaxBytes');
        if (!status || !button || !iocText) return;
        const parsed = parseIocLines(iocText.value);
        if (parsed.errors.length) {
            status.textContent = parsed.errors.slice(0, 3).join('; ') +
                (parsed.errors.length > 3 ? ` (+${parsed.errors.length - 3} more)` : '');
            status.style.color = '#f85149';
            return;
        }
        if (parsed.iocs.length > MAX_IOCS) {
            status.textContent = `${parsed.iocs.length} IOCs parsed; the maximum is ${MAX_IOCS}`;
            status.style.color = '#f85149';
            return;
        }
        /* admin auth required; uses memory adminApiKey (never persisted) */
        if (!adminApiKey) {
            status.textContent = 'Admin API key required (memory only) — enter it above or in Response -> Admin API key';
            status.style.color = '#f85149';
            return;
        }
        runInFlight = true;
        button.disabled = true;
        status.textContent = 'Scanning...';
        status.style.color = '#8b949e';
        const requestId = ++runRequestId;
        try {
            const response = await request('/api/hunt/retro', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ iocs: parsed.iocs, max_bytes: Number(maxBytes ? maxBytes.value : 0) || undefined }),
            }, adminApiKey);
            const data = await response.json().catch(() => ({}));
            if (requestId !== runRequestId) return;
            if (response.status === 401) { setStatus('admin auth required', false); throw new Error(apiErrorMessage(data, 'admin API key required')); }
            if (response.status === 503) throw new Error(apiErrorMessage(data, 'retro hunt capacity is busy — retry shortly'));
            if (!response.ok) throw new Error(apiErrorMessage(data, `HTTP ${response.status}`));
            status.textContent = `Hunt ${data.hunt_id} finished: ${data.matched_lines ?? 0} matched line(s)`;
            status.style.color = '#3fb950';
            showHunt(data);
            loadHistory();
        } catch (error) {
            if (requestId !== runRequestId) return;
            status.textContent = `Hunt failed: ${error.message}`;
            status.style.color = '#f85149';
        } finally {
            runInFlight = false;
            if (button) button.disabled = false;
        }
    }

    /* ---- Hunt history (read) ---- */
    function renderHistory(hunts) {
        const body = element('retroHuntHistory');
        if (!body) return;
        if (!hunts.length) {
            body.innerHTML = '<tr><td colspan="10" class="muted">No hunts recorded</td></tr>';
            return;
        }
        body.innerHTML = hunts.map((hunt, index) => {
            const source = hunt.source === 'history' ? 'history' : 'memory';
            return `<tr data-hunt-index="${index}" title="${escapeHtml(hunt.hunt_id)}">
                <td class="rule">${escapeHtml(hunt.hunt_id ?? '')}</td>
                <td><span class="badge ${source === 'memory' ? 'state-recent' : 'muted'}">${escapeHtml(source)}</span></td>
                <td class="muted">${escapeHtml(hunt.started_at ?? '')}</td>
                <td>${escapeHtml(String(hunt.ioc_count ?? 0))}</td>
                <td>${escapeHtml(String(hunt.scanned_lines ?? 0))}</td>
                <td>${escapeHtml(String(hunt.matched_lines ?? 0))}</td>
                <td>${escapeHtml(String(hunt.match_count ?? 0))}</td>
                <td>${hunt.truncated ? 'yes' : 'no'}</td>
                <td>${escapeHtml(hunt.stopped_reason ?? 'completed')}</td>
                <td class="optional-col muted">${escapeHtml(hunt.events_file ?? '')}</td>
            </tr>`;
        }).join('');
    }
    async function loadHistory() {
        const requestId = ++historyRequestId;
        const body = element('retroHuntHistory');
        if (!body) return;
        body.innerHTML = '<tr><td colspan="10" class="muted">Loading...</td></tr>';
        try {
            const response = await request('/api/hunt/retro');
            if (requestId !== historyRequestId) return;
            if (response.status === 401) { setStatus('read auth required', false); throw new Error('read API key required'); }
            const data = await response.json().catch(() => ({}));
            if (requestId !== historyRequestId) return;
            if (!response.ok) throw new Error(apiErrorMessage(data, `HTTP ${response.status}`));
            historyItems = Array.isArray(data.hunts) ? data.hunts : [];
            renderHistory(historyItems);
        } catch (error) {
            if (requestId !== historyRequestId) return;
            body.innerHTML = `<tr><td colspan="10" class="muted">Unable to load hunt history: ${escapeHtml(error.message)}</td></tr>`;
        }
    }
    async function loadHuntDetail(huntId) {
        const requestId = ++detailRequestId;
        currentHuntId = huntId; /* invalidates any in-flight detail for another hunt */
        const status = element('retroHuntStatus');
        try {
            const response = await request(`/api/hunt/retro/${encodeURIComponent(huntId)}`);
            if (requestId !== detailRequestId || currentHuntId !== huntId) return;
            if (response.status === 401) { setStatus('read auth required', false); throw new Error('read API key required'); }
            const data = await response.json().catch(() => ({}));
            if (requestId !== detailRequestId || currentHuntId !== huntId) return;
            if (!response.ok) throw new Error(apiErrorMessage(data, `HTTP ${response.status}`));
            showHunt(data);
            if (status) {
                status.textContent = data.source === 'history'
                    ? 'Loaded persisted summary (history) — matches are summary-only'
                    : 'Loaded hunt from this session (memory)';
                status.style.color = '#8b949e';
            }
        } catch (error) {
            if (requestId !== detailRequestId || currentHuntId !== huntId) return;
            if (status) {
                status.textContent = `Hunt detail unavailable: ${error.message}`;
                status.style.color = '#f85149';
            }
        }
    }

    /* ---- Wiring ---- */
    function refreshRetroHunt() {
        loadHistory();
        const adminInput = element('retroHuntAdminKey');
        if (adminInput && !adminInput.value && adminApiKey) adminInput.value = adminApiKey;
    }
    function wireRetroHuntTab() {
        const tab = document.querySelector('[data-view="retroHuntView"]');
        /* the main inline script already registered activateTab on .tab buttons;
         * this extra listener only triggers the data load for this view */
        if (tab) tab.addEventListener('click', refreshRetroHunt);
        const run = element('retroHuntRun');
        if (run) run.addEventListener('click', runHunt);
        const refresh = element('retroHuntRefresh');
        if (refresh) refresh.addEventListener('click', refreshRetroHunt);
        const historyBody = element('retroHuntHistory');
        if (historyBody) historyBody.addEventListener('click', event => {
            const row = event.target.closest('tr[data-hunt-index]');
            if (!row) return;
            const hunt = (historyItems || [])[Number(row.dataset.huntIndex)];
            if (hunt && hunt.hunt_id) loadHuntDetail(hunt.hunt_id);
        });
        /* deep link: index.html's initialize() view map does not know this view,
         * so handle ?view=retro_hunt here; tab.click() fires both listeners */
        if (new URLSearchParams(location.search).get('view') === 'retro_hunt' && tab) tab.click();
    }

    wireRetroHuntTab();
})();
