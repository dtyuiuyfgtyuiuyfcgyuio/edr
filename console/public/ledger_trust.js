/* Alert ledger chain-trust display and evidence gating shared by the console
 * UI and its tests.
 *
 * Backend contract (console/server.js /api/alerts, /api/export/alerts,
 * /api/alerts/:caseId/timeline):
 *  - Responses carry chain_trust {status: verified|legacy|mixed|missing|
 *    broken|unreadable|limit_exceeded, total, legacyPrefix, brokenAt, issues,
 *    reason}, completeness {status: complete|truncated|unavailable, ...} and
 *    snapshot {id, bytes} (or {status:'missing'} on legacy readers).
 *  - Real playbook execution and delete-file submission stay blocked in the
 *    UI unless chain_trust.status === 'verified'.
 *  - 401 or refresh failure clears alert evidence and stale delete targets.
 */
(function(root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.LedgerTrust = factory();
    }
})(typeof self !== 'undefined' ? self : this, function() {
    let alertChainTrust = { status: 'unknown' };

    function ledgerTrustText(trust, completeness) {
        const status = trust?.status || 'unknown';
        let text = status === 'verified' ? 'Chain verified' :
            status === 'legacy' ? 'Legacy history — unverified' :
            status === 'mixed' ? 'Mixed history — legacy prefix or encoding unverified' :
            status === 'missing' ? 'Missing ledger — not verified' : 'Chain not verified';
        if (completeness?.status === 'truncated') text += '; partial history';
        return text;
    }

    function canUseAlertEvidence() {
        return alertChainTrust.status === 'verified';
    }

    /* payload = API response body; deps come from the caller (index.html) so
     * this module stays DOM-free and directly requireable. */
    function setAlertLedgerTrust(payload, deps) {
        alertChainTrust = payload?.chain_trust || { status: 'unknown' };
        const label = deps?.getElementById ? deps.getElementById('alertsLedgerTrust') : null;
        if (label) label.textContent = ledgerTrustText(alertChainTrust, payload?.completeness);
        if (!canUseAlertEvidence()) {
            if (deps?.selectedAlerts) deps.selectedAlerts.clear();
            if (deps?.selectAll) deps.selectAll.checked = false;
            if (deps?.updateBulkBar) deps.updateBulkBar();
            if (deps?.updateDeleteFileFormState) deps.updateDeleteFileFormState();
        }
    }

    /* Live WebSocket records have no on-disk verification yet. */
    function markTrustUnknown() {
        alertChainTrust = { status: 'unknown' };
        return ledgerTrustText(alertChainTrust, null);
    }

    function trustState() {
        return { ...alertChainTrust };
    }

    return { ledgerTrustText, canUseAlertEvidence, setAlertLedgerTrust, markTrustUnknown, trustState };
});
