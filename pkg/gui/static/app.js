document.addEventListener('DOMContentLoaded', () => {
    // DOM Elements
    const caCN = document.getElementById('ca-cn');
    const caExpiry = document.getElementById('ca-expiry');
    const caBundlePath = document.getElementById('ca-bundle-path');
    const queueList = document.getElementById('queue-list');
    const queueCount = document.getElementById('queue-count');
    const emptyState = document.getElementById('empty-state');
    const logContainer = document.getElementById('log-container');
    const clearLogsBtn = document.getElementById('clear-logs');
    const toastContainer = document.getElementById('toast-container');

    // UI Cache of requests
    let activeRequests = [];
    let serverNoPIN = false;

    // Helper: Add log entry
    function log(message, type = 'info') {
        const entry = document.createElement('div');
        entry.className = `log-entry ${type}`;
        const time = new Date().toLocaleTimeString();
        entry.textContent = `[${time}] ${message}`;
        logContainer.appendChild(entry);
        logContainer.scrollTop = logContainer.scrollHeight;
    }

    // Helper: Show toast notification
    function showToast(message, type = 'info') {
        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        
        let icon = '';
        if (type === 'success') {
            icon = `<svg viewBox="0 0 24 24" width="18" height="18" stroke="currentColor" stroke-width="2.5" fill="none" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>`;
        } else if (type === 'error') {
            icon = `<svg viewBox="0 0 24 24" width="18" height="18" stroke="currentColor" stroke-width="2.5" fill="none" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>`;
        } else {
            icon = `<svg viewBox="0 0 24 24" width="18" height="18" stroke="currentColor" stroke-width="2.5" fill="none" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>`;
        }

        toast.innerHTML = `
            ${icon}
            <span class="toast-message">${message}</span>
        `;
        toastContainer.appendChild(toast);

        // Slide out and remove after 4 seconds
        setTimeout(() => {
            toast.style.animation = 'fadeOut 0.5s forwards';
            setTimeout(() => toast.remove(), 500);
        }, 4000);
    }

    // Fetch CA Info
    async function fetchCAInfo() {
        try {
            const res = await fetch('/api/info');
            if (!res.ok) throw new Error('Failed to fetch CA metadata');
            const data = await res.json();
            
            caCN.textContent = data.ca_cn || 'Unknown CA';
            caExpiry.textContent = data.ca_expiry ? new Date(data.ca_expiry).toLocaleString() : 'Never';
            caBundlePath.textContent = data.bundle_path || 'N/A';
            caBundlePath.title = data.bundle_path || '';
            serverNoPIN = data.no_pin || false;
            log(`Root CA metadata loaded. CN: ${data.ca_cn} (PIN-less: ${serverNoPIN})`, 'system');
        } catch (err) {
            log(`Failed to fetch CA info: ${err.message}`, 'error');
            showToast('Failed to load CA details', 'error');
        }
    }

    // Handle Verify Submission (Approve / Reject)
    async function handleVerify(requestId, action, pinVal = '') {
        const card = document.querySelector(`[data-id="${requestId}"]`);
        const inputs = card ? card.querySelectorAll('input, button') : [];
        
        // Disable actions during API call
        inputs.forEach(el => el.disabled = true);

        try {
            const res = await fetch('/api/requests/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    id: requestId,
                    pin: pinVal,
                    action: action
                })
            });

            const data = await res.json();

            if (!res.ok) {
                throw new Error(data.error || 'Verification failed');
            }

            if (action === 'approve') {
                showToast(`Request from ${data.client_name} approved and certificate signed!`, 'success');
                log(`Certificate signed for client "${data.client_name}"`, 'success');
            } else {
                showToast(`Request from ${data.client_name} rejected.`, 'info');
                log(`Client "${data.client_name}" request rejected`, 'warn');
            }

        } catch (err) {
            showToast(err.message, 'error');
            log(`Action "${action}" failed for request ${requestId}: ${err.message}`, 'error');
            // Re-enable inputs on failure so user can try again
            inputs.forEach(el => el.disabled = false);
        }
    }

    // Render Request Cards
    function renderRequests(requests) {
        activeRequests = requests;
        
        // Filter out completed requests (we only display pending)
        const pending = requests.filter(r => r.status === 'pending');
        
        queueCount.textContent = `${pending.length} pending`;

        // Clear existing card elements, leaving empty state if no pending
        const existingCards = queueList.querySelectorAll('.request-card');
        existingCards.forEach(card => card.remove());

        if (pending.length === 0) {
            emptyState.style.display = 'flex';
            return;
        }

        emptyState.style.display = 'none';

        pending.forEach(req => {
            const card = document.createElement('div');
            card.className = `request-card status-${req.status}`;
            card.dataset.id = req.id;

            // Extract SAN details for presentation
            const sans = [];
            if (req.dns_names) sans.push(...req.dns_names.map(d => `DNS:${d}`));
            if (req.ip_addresses) sans.push(...req.ip_addresses.map(ip => `IP:${ip}`));
            const sanText = sans.length > 0 ? sans.join(', ') : 'None';

            const pinSectionHtml = serverNoPIN ? `
                <div class="verification-section">
                    <label class="verification-label">
                        <span>Out-of-band Authorization</span>
                        <span class="text-muted">(PIN verification disabled)</span>
                    </label>
                    <div class="verification-actions">
                        <button class="btn btn-primary" id="btn-approve-${req.id}">
                            <svg viewBox="0 0 24 24" width="16" height="16" stroke="currentColor" stroke-width="2.5" fill="none" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>
                            Approve Request
                        </button>
                        <button class="btn btn-danger" id="btn-reject-${req.id}">
                            Reject
                        </button>
                    </div>
                </div>
            ` : `
                <div class="verification-section">
                    <label class="verification-label">
                        <span>PIN Code Verification</span>
                        <span class="text-muted">(Obtain from client user)</span>
                    </label>
                    <div class="verification-actions">
                        <div class="pin-input-container">
                            <input type="text" maxlength="6" placeholder="000000" class="pin-input" id="pin-${req.id}">
                        </div>
                        <button class="btn btn-primary" id="btn-approve-${req.id}">
                            <svg viewBox="0 0 24 24" width="16" height="16" stroke="currentColor" stroke-width="2.5" fill="none" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>
                            Approve
                        </button>
                        <button class="btn btn-danger" id="btn-reject-${req.id}">
                            Reject
                        </button>
                    </div>
                </div>
            `;

            card.innerHTML = `
                <div class="card-top">
                    <div class="client-info">
                        <h3>
                            <svg viewBox="0 0 24 24" width="16" height="16" stroke="currentColor" stroke-width="2.5" fill="none" stroke-linecap="round" stroke-linejoin="round" style="color: var(--accent-primary)"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect><rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect><line x1="6" y1="6" x2="6.01" y2="6"></line><line x1="6" y1="18" x2="6.01" y2="18"></line></svg>
                            ${req.name}
                        </h3>
                        <span class="client-ip">Remote Address: ${req.remote_addr}</span>
                    </div>
                    <span class="card-badge pending">Pending Approval</span>
                </div>
                
                <div class="card-meta">
                    <div class="meta-row">
                        <span class="meta-label">Subject CN</span>
                        <span class="meta-val" title="${req.subject}">${req.subject}</span>
                    </div>
                    <div class="meta-row">
                        <span class="meta-label">Alt Names</span>
                        <span class="meta-val" title="${sanText}">${sanText}</span>
                    </div>
                    <div class="meta-row">
                        <span class="meta-label">Public Key Fingerprint</span>
                        <span class="meta-val" title="${req.pubkey_fingerprint}">${req.pubkey_fingerprint.substring(0, 24)}...</span>
                    </div>
                </div>

                ${pinSectionHtml}
            `;

            queueList.appendChild(card);

            // Bind Approval Action
            const approveBtn = document.getElementById(`btn-approve-${req.id}`);
            const rejectBtn = document.getElementById(`btn-reject-${req.id}`);

            if (serverNoPIN) {
                approveBtn.addEventListener('click', () => {
                    handleVerify(req.id, 'approve', '');
                });
            } else {
                const pinIn = document.getElementById(`pin-${req.id}`);
                approveBtn.addEventListener('click', () => {
                    const val = pinIn.value.trim();
                    if (val.length !== 6 || isNaN(val)) {
                        showToast('Please enter a valid 6-digit number', 'error');
                        return;
                    }
                    handleVerify(req.id, 'approve', val);
                });

                // Allow enter key submission
                pinIn.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter') {
                        approveBtn.click();
                    }
                });
            }

            rejectBtn.addEventListener('click', () => {
                if (confirm(`Are you sure you want to reject the request from ${req.name}?`)) {
                    handleVerify(req.id, 'reject');
                }
            });
        });
    }

    // Set up SSE Event Stream
    function initEventStream() {
        const es = new EventSource('/api/events');

        es.onopen = () => {
            log('Real-time updates connection established.', 'info');
            document.querySelector('.status-indicator').classList.add('live');
        };

        es.onerror = (err) => {
            log('EventSource connection lost. Attempting reconnect...', 'warn');
            document.querySelector('.status-indicator').classList.remove('live');
        };

        es.addEventListener('queue', (e) => {
            try {
                const reqs = JSON.parse(e.data);
                renderRequests(reqs);
            } catch (err) {
                console.error('Failed to parse queue event data', err);
            }
        });

        es.addEventListener('log', (e) => {
            try {
                const logData = JSON.parse(e.data);
                log(logData.message, logData.type);
            } catch (err) {
                console.error('Failed to parse log event data', err);
            }
        });
    }

    // Event Handlers
    clearLogsBtn.addEventListener('click', () => {
        logContainer.innerHTML = '';
        log('Logs cleared.', 'system');
    });

    // Initialize Page
    fetchCAInfo();
    initEventStream();
});
