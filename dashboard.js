/**
 * CyberSOC Dashboard v3 — Full-featured threat intelligence platform.
 * Dashboard + Threat Briefing + Education Center + Content Generator + Settings
 * With Chart.js visualizations, keyboard shortcuts, export, and toast notifications.
 */

// ─── State ───
let threatData = null;
let glossary = {};
let bookmarks = {};
let briefingData = null;
let currentSort = { column: 'cvss_score', direction: 'desc' };
let currentTab = 'all';
let selectedCveId = null;
let hoverTimeout = null;
let charts = {};
let refreshIntervalId = null;
let activeFilters = {
    severity: ['critical', 'high', 'medium', 'low'],
    kev: false, stack: false, canada: false,
    search: '', days: 0,
};

// ─── Init ───
document.addEventListener('DOMContentLoaded', () => {
    updateClock();
    setInterval(updateClock, 1000);
    loadData();
    loadGlossary();
    initKeyboardShortcuts();
    setAutoRefresh(5 * 60 * 1000);
});

async function loadData() {
    try {
        const [threatResp, configResp] = await Promise.all([
            fetch('/api/threats'), fetch('/api/config')
        ]);
        threatData = await threatResp.json();
        const config = await configResp.json();
        bookmarks = config.bookmarks || {};
        renderAll();
        updateDataFreshness();
        loadSettingsFromConfig(config);
    } catch (e) {
        console.error('Load error:', e);
        showToast('error', 'Failed to load threat data. Is the server running?');
    }
}

async function loadGlossary() {
    try { glossary = await (await fetch('/api/glossary')).json(); }
    catch (e) { console.error('Glossary error:', e); }
}

async function refreshData() {
    const btn = document.getElementById('refresh-btn');
    btn.textContent = '⟳ Refreshing...'; btn.disabled = true;
    showToast('info', 'Refreshing threat data from all sources...');
    try {
        await fetch('/api/refresh', { method: 'POST' });
        setTimeout(async () => {
            await loadData();
            btn.textContent = '⟳ Refresh'; btn.disabled = false;
            showToast('success', 'Threat data refreshed successfully.');
        }, 3000);
    } catch (e) {
        btn.textContent = '⟳ Refresh'; btn.disabled = false;
        showToast('error', 'Failed to refresh data.');
    }
}

function setAutoRefresh(ms) {
    if (refreshIntervalId) clearInterval(refreshIntervalId);
    if (ms > 0) {
        refreshIntervalId = setInterval(loadData, ms);
    }
}

// ─── View Switching ───
function switchView(el) {
    document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    el.classList.add('active');
    const viewId = 'view-' + el.dataset.view;
    document.getElementById(viewId).classList.add('active');
    if (el.dataset.view === 'briefing') loadBriefing();
    if (el.dataset.view === 'settings') initSettingsView();
    // Close mobile nav
    document.querySelector('.header-center')?.classList.remove('mobile-open');
}

function switchToView(viewName) {
    const tab = document.querySelector(`[data-view="${viewName}"]`);
    if (tab) switchView(tab);
}

function toggleMobileNav() {
    document.querySelector('.header-center')?.classList.toggle('mobile-open');
}

// ─── Render All Dashboard Panels ───
function renderAll() {
    if (!threatData) return;
    renderGauge(); renderKPIs(); renderCanadaSectors(); renderRansomware();
    renderCveTable(); renderNewsFeed(); updateLastUpdated();
    renderCharts();
}

function updateClock() {
    const now = new Date();
    document.getElementById('clock').textContent = now.toLocaleTimeString('en-US', {
        hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true
    }) + ' ' + Intl.DateTimeFormat().resolvedOptions().timeZone.split('/').pop();
}

function updateLastUpdated() {
    if (threatData?.collected_at) {
        const d = new Date(threatData.collected_at);
        document.getElementById('last-updated').textContent = `Updated: ${d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' })}`;
    }
}

function updateDataFreshness() {
    if (!threatData?.collected_at) return;
    const el = document.getElementById('data-freshness');
    const age = Date.now() - new Date(threatData.collected_at);
    const mins = Math.floor(age / 60000);
    el.classList.remove('stale', 'old');
    if (mins > 60) el.classList.add('old');
    else if (mins > 15) el.classList.add('stale');
}

// ─── KPI Stats ───
function renderKPIs() {
    const cves = threatData.cves || [];
    const sc = threatData.severity_counts || {};
    animateCounter('kpi-total', threatData.total_cves || cves.length);
    animateCounter('kpi-critical', sc.critical || 0);
    animateCounter('kpi-kev', threatData.kev_count || 0);
    animateCounter('kpi-stack', threatData.stack_affected || 0);
    animateCounter('kpi-high-epss', cves.filter(c => c.epss_score > 0.5).length);
    const sectorsHit = new Set();
    cves.forEach(c => (c.sectors || []).forEach(s => sectorsHit.add(s.sector)));
    animateCounter('kpi-canada', sectorsHit.size);
}

function animateCounter(elementId, targetValue) {
    const el = document.getElementById(elementId);
    if (!el) return;
    const duration = 600;
    const startTime = performance.now();
    const startValue = parseInt(el.textContent) || 0;
    function update(now) {
        const elapsed = now - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = Math.round(startValue + (targetValue - startValue) * eased);
        if (progress < 1) requestAnimationFrame(update);
    }
    requestAnimationFrame(update);
}

// ─── Threat Gauge ───
function renderGauge() {
    const tl = threatData.threat_level || {};
    const sc = threatData.severity_counts || {};
    const score = Math.min(100, (tl.score || 0) * 3);

    const scoreEl = document.getElementById('gauge-score');
    scoreEl.textContent = score;
    const colors = { low: 'var(--low)', elevated: 'var(--medium)', high: 'var(--high)', critical: 'var(--critical)' };
    scoreEl.style.color = colors[tl.level] || 'var(--low)';

    const label = document.getElementById('gauge-label');
    label.textContent = tl.level?.toUpperCase() || 'LOW';
    label.className = 'gauge-label ' + (tl.level || 'low');

    document.getElementById('gauge-reason').textContent = tl.reason || '';
    document.getElementById('count-critical').textContent = sc.critical || 0;
    document.getElementById('count-high').textContent = sc.high || 0;
    document.getElementById('count-medium').textContent = sc.medium || 0;
    document.getElementById('count-low').textContent = sc.low || 0;

    const fill = document.getElementById('gauge-fill');
    const maxArc = 251;
    const pct = score / 100;
    fill.setAttribute('stroke-dasharray', `${pct * maxArc} ${maxArc}`);
    fill.setAttribute('stroke', colors[tl.level] || '#00e676');
}

// ─── Charts ───
function renderCharts() {
    if (!threatData?.cves) return;
    renderSeverityChart();
    renderAttackChart();
    renderEpssChart();
    renderTimelineChart();
}

function renderSeverityChart() {
    const sc = threatData.severity_counts || {};
    const ctx = document.getElementById('chart-severity');
    if (!ctx) return;
    if (charts.severity) charts.severity.destroy();
    charts.severity = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [sc.critical || 0, sc.high || 0, sc.medium || 0, sc.low || 0],
                backgroundColor: ['#ff1744', '#ff9100', '#ffc400', '#00e676'],
                borderColor: '#1a2233',
                borderWidth: 2,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '65%',
            plugins: {
                legend: { display: true, position: 'bottom', labels: { color: '#94a3b8', font: { size: 10 }, padding: 8, boxWidth: 10 } },
            },
        },
    });
}

function renderAttackChart() {
    const cves = threatData.cves || [];
    const tacticCounts = {};
    cves.forEach(c => {
        (c.attack_techniques || []).forEach(t => {
            tacticCounts[t.tactic] = (tacticCounts[t.tactic] || 0) + 1;
        });
    });
    const sorted = Object.entries(tacticCounts).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const ctx = document.getElementById('chart-attack');
    if (!ctx || !sorted.length) return;
    if (charts.attack) charts.attack.destroy();
    const tacticColors = {
        'Initial Access': '#e53935', 'Execution': '#d81b60', 'Persistence': '#8e24aa',
        'Privilege Escalation': '#5e35b1', 'Defense Evasion': '#3949ab', 'Credential Access': '#1e88e5',
        'Lateral Movement': '#00897b', 'Collection': '#43a047', 'Impact': '#ff1744',
    };
    charts.attack = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: sorted.map(([t]) => t.split(' ').slice(0, 2).join(' ')),
            datasets: [{
                data: sorted.map(([, c]) => c),
                backgroundColor: sorted.map(([t]) => (tacticColors[t] || '#3b82f6') + 'aa'),
                borderColor: sorted.map(([t]) => tacticColors[t] || '#3b82f6'),
                borderWidth: 1,
                borderRadius: 4,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: 'y',
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { color: 'rgba(42,54,84,0.3)' }, ticks: { color: '#64748b', font: { size: 10 } } },
                y: { grid: { display: false }, ticks: { color: '#94a3b8', font: { size: 9 } } },
            },
        },
    });
}

function renderEpssChart() {
    const cves = threatData.cves || [];
    const bins = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const binLabels = ['0-10%', '10-20%', '20-30%', '30-40%', '40-50%', '50-60%', '60-70%', '70-80%', '80-90%', '90-100%'];
    cves.forEach(c => {
        const idx = Math.min(Math.floor((c.epss_score || 0) * 10), 9);
        bins[idx]++;
    });
    const ctx = document.getElementById('chart-epss');
    if (!ctx) return;
    if (charts.epss) charts.epss.destroy();
    charts.epss = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: binLabels,
            datasets: [{
                data: bins,
                backgroundColor: bins.map((_, i) => {
                    if (i >= 7) return '#ff174488';
                    if (i >= 5) return '#ff910088';
                    if (i >= 3) return '#ffc40088';
                    return '#00e67688';
                }),
                borderRadius: 3,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { display: false }, ticks: { color: '#64748b', font: { size: 9 }, maxRotation: 45 } },
                y: { grid: { color: 'rgba(42,54,84,0.3)' }, ticks: { color: '#64748b', font: { size: 10 } }, beginAtZero: true },
            },
        },
    });
}

function renderTimelineChart() {
    const cves = threatData.cves || [];
    const dateCounts = {};
    cves.forEach(c => {
        if (!c.published) return;
        const day = c.published.substring(0, 10);
        dateCounts[day] = (dateCounts[day] || 0) + 1;
    });
    const sorted = Object.entries(dateCounts).sort((a, b) => a[0].localeCompare(b[0]));
    const ctx = document.getElementById('chart-timeline');
    if (!ctx || !sorted.length) return;
    if (charts.timeline) charts.timeline.destroy();
    charts.timeline = new Chart(ctx, {
        type: 'line',
        data: {
            labels: sorted.map(([d]) => { const p = d.split('-'); return `${p[1]}/${p[2]}`; }),
            datasets: [{
                data: sorted.map(([, c]) => c),
                borderColor: '#3b82f6',
                backgroundColor: 'rgba(59, 130, 246, 0.1)',
                fill: true,
                tension: 0.4,
                pointRadius: 3,
                pointBackgroundColor: '#3b82f6',
                borderWidth: 2,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { display: false }, ticks: { color: '#64748b', font: { size: 9 } } },
                y: { grid: { color: 'rgba(42,54,84,0.3)' }, ticks: { color: '#64748b', font: { size: 10 } }, beginAtZero: true },
            },
        },
    });
}

// ─── Canada Sectors ───
function renderCanadaSectors() {
    const container = document.getElementById('canada-sectors');
    const risk = threatData.canada_sector_risk || {};
    const order = ['energy', 'healthcare', 'finance', 'transportation', 'water', 'manufacturing'];
    let html = '';
    for (const sid of order) {
        const s = risk[sid] || {};
        const level = s.level || 'none';
        const barWidth = Math.min(Math.max((s.score || 0) / 10 * 100, 5), 100);
        const badgeStyle = { critical: 'background:var(--critical-bg);color:var(--critical)', high: 'background:var(--high-bg);color:var(--high)', medium: 'background:var(--medium-bg);color:var(--medium)', low: 'background:var(--low-bg);color:var(--low)', none: 'background:rgba(255,255,255,0.03);color:var(--text-muted)' };
        html += `<div class="sector-row"><span class="sector-icon">${s.icon || '📊'}</span><span class="sector-name">${s.label || sid}</span><div class="sector-bar-container"><div class="sector-bar ${level}" style="width:${barWidth}%"></div></div><span class="sector-risk-badge" style="${badgeStyle[level]}">${level === 'none' ? '—' : level.charAt(0).toUpperCase()}</span></div>`;
    }
    container.innerHTML = html;
}

// ─── Ransomware ───
function renderRansomware() {
    const container = document.getElementById('ransomware-list');
    const victims = (threatData.ransomware || {}).recent_victims || [];
    if (!victims.length) { container.innerHTML = '<div class="empty-state" style="padding:16px;font-size:12px">No ransomware data</div>'; return; }
    const sorted = [...victims].sort((a, b) => (b.is_canadian ? 1 : 0) - (a.is_canadian ? 1 : 0));
    let html = '';
    for (const v of sorted.slice(0, 15)) {
        const searchUrl = `https://www.google.com/search?q=${encodeURIComponent(v.name + ' ' + v.group + ' ransomware')}`;
        html += `<div class="ransomware-victim ${v.is_canadian ? 'canadian' : ''}" style="cursor:pointer" onclick="window.open('${searchUrl}', '_blank')"><span class="victim-name">${v.is_canadian ? '🇨🇦 ' : ''}${escapeHtml(v.name)} <span style="font-size:10px;color:var(--accent)">🔗</span></span><span class="victim-group">${escapeHtml(v.group)}</span></div>`;
    }
    container.innerHTML = html;
}

// ─── CVE Table ───
function calcThreatScore(cve) {
    let s = 0;
    s += (cve.cvss_score / 10) * 40;
    s += (cve.epss_score || 0) * 30;
    if (cve.is_kev) s += 20;
    if (cve.affects_my_stack) s += 5;
    if (cve.sectors?.length) s += 5;
    return Math.min(100, Math.round(s));
}

function renderCveTable() {
    const tbody = document.getElementById('cve-tbody');
    let cves = getFilteredCves();
    cves.forEach(c => { c.threat_score = calcThreatScore(c); });
    cves.sort((a, b) => {
        let aV = a[currentSort.column], bV = b[currentSort.column];
        if (typeof aV === 'string') { aV = aV.toLowerCase(); bV = (bV||'').toLowerCase(); }
        return currentSort.direction === 'desc' ? (bV > aV ? 1 : -1) : (aV > bV ? 1 : -1);
    });
    document.getElementById('cve-count').textContent = `${cves.length} of ${threatData.total_cves} CVEs`;
    let html = '';
    for (const cve of cves) {
        const sevClass = cve.cvss_score >= 9 ? 'critical' : cve.cvss_score >= 7 ? 'high' : cve.cvss_score >= 4 ? 'medium' : 'low';
        const epssColor = cve.epss_score > 0.7 ? 'var(--critical)' : cve.epss_score > 0.3 ? 'var(--high)' : cve.epss_score > 0.1 ? 'var(--medium)' : 'var(--low)';
        const product = cve.affected_products?.[0] ? `${cve.affected_products[0].vendor} ${cve.affected_products[0].product}`.substring(0, 22) : '—';
        let flags = '';
        if (cve.is_kev) flags += '<span class="badge badge-kev">KEV</span> ';
        if (cve.affects_my_stack) flags += '<span class="badge badge-stack">MY STACK</span> ';
        if (cve.sectors?.length) flags += '<span class="badge badge-canada">🇨🇦</span> ';
        if (cve.attack_techniques?.length) flags += `<span class="badge badge-attack">${cve.attack_techniques[0].id}</span> `;
        const bm = bookmarks[cve.id];
        const bmIcon = bm ? ({ watching: '👁️', patched: '✅', needs_action: '🔴', not_affected: '⬜' }[bm.status] || '⭐') : '☆';
        const scoreColor = cve.threat_score >= 75 ? 'var(--critical)' : cve.threat_score >= 50 ? 'var(--high)' : cve.threat_score >= 25 ? 'var(--medium)' : 'var(--low)';
        html += `<tr class="${selectedCveId === cve.id ? 'selected' : ''}" onclick="selectCve('${cve.id}')" onmouseenter="showHoverBubble(event, '${cve.id}')" onmouseleave="hideHoverBubble()">
            <td><span class="cve-id">${cve.id}</span></td>
            <td><span class="badge badge-${sevClass}">${cve.cvss_score.toFixed(1)}</span></td>
            <td><div class="epss-bar-cell"><div class="epss-bar"><div class="epss-fill" style="width:${cve.epss_score*100}%;background:${epssColor}"></div></div><span style="font-family:var(--font-mono);font-size:11px">${(cve.epss_score*100).toFixed(1)}%</span></div></td>
            <td><span style="font-family:var(--font-mono);font-size:13px;font-weight:700;color:${scoreColor}">${cve.threat_score}</span></td>
            <td style="font-size:11px;color:var(--text-secondary);max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(product)}</td>
            <td>${flags}</td>
            <td><button class="bookmark-btn ${bm?'bookmarked':''}" onclick="event.stopPropagation();toggleBookmark('${cve.id}')">${bmIcon}</button></td>
        </tr>`;
    }
    tbody.innerHTML = html || '<tr><td colspan="7" class="empty-state">No CVEs match filters</td></tr>';
}

function getFilteredCves() {
    if (!threatData?.cves) return [];
    let cves = [...threatData.cves];
    if (currentTab === 'watchlist') cves = cves.filter(c => bookmarks[c.id]);
    if (activeFilters.days > 0) { const cut = new Date(); cut.setDate(cut.getDate() - activeFilters.days); cves = cves.filter(c => new Date(c.published) >= cut); }
    cves = cves.filter(c => { const s = c.cvss_score >= 9 ? 'critical' : c.cvss_score >= 7 ? 'high' : c.cvss_score >= 4 ? 'medium' : 'low'; return activeFilters.severity.includes(s); });
    if (activeFilters.kev) cves = cves.filter(c => c.is_kev);
    if (activeFilters.stack) cves = cves.filter(c => c.affects_my_stack);
    if (activeFilters.canada) cves = cves.filter(c => c.sectors?.length > 0);
    if (activeFilters.search) { const q = activeFilters.search.toLowerCase(); cves = cves.filter(c => [c.id, c.description, ...(c.affected_products||[]).map(p=>`${p.vendor} ${p.product}`)].join(' ').toLowerCase().includes(q)); }
    return cves;
}

// ─── Hover Info Bubble ───
function showHoverBubble(event, cveId) {
    clearTimeout(hoverTimeout);
    hoverTimeout = setTimeout(() => {
        const cve = threatData.cves.find(c => c.id === cveId);
        if (!cve) return;
        const bubble = document.getElementById('hover-bubble');
        const content = document.getElementById('hover-bubble-content');
        const score = calcThreatScore(cve);
        const scoreColor = score >= 75 ? 'var(--critical)' : score >= 50 ? 'var(--high)' : score >= 25 ? 'var(--medium)' : 'var(--low)';
        const desc = (cve.description || '').substring(0, 200);
        const products = (cve.affected_products || []).slice(0, 3).map(p => `${p.vendor} ${p.product}`).join(', ') || 'Unknown';
        content.innerHTML = `
            <h4>${cve.id}</h4>
            <div class="bubble-score"><span class="bubble-score-num" style="color:${scoreColor}">${score}</span><span style="font-size:11px;color:var(--text-muted)">/100 Threat Score</span></div>
            <div class="bubble-section"><div class="bubble-label">What is this?</div><div class="bubble-text">${escapeHtml(desc)}...</div></div>
            <div class="bubble-section"><div class="bubble-label">Affected Products</div><div class="bubble-text">${escapeHtml(products)}</div></div>
            ${cve.attack_techniques?.length ? `<div class="bubble-section"><div class="bubble-label">Attack Method</div><div class="bubble-text">${cve.attack_techniques.map(t => `<span class="badge badge-attack">${t.id}</span> ${escapeHtml(t.name)}`).join('<br>')}</div></div>` : ''}
            ${cve.is_kev ? '<div style="color:var(--critical);font-weight:600;font-size:12px">⚠️ ACTIVELY EXPLOITED IN THE WILD</div>' : ''}
            <div class="learn-more-hint">Click row for details · Double-click for Education Center 🎓</div>`;
        bubble.style.display = 'block';
        const rect = event.target.closest('tr').getBoundingClientRect();
        bubble.style.left = Math.min(rect.right + 10, window.innerWidth - 400) + 'px';
        bubble.style.top = Math.max(10, rect.top - 50) + 'px';
    }, 400);
}

function hideHoverBubble() {
    clearTimeout(hoverTimeout);
    document.getElementById('hover-bubble').style.display = 'none';
}

// ─── News Feed ───
function renderNewsFeed() {
    const container = document.getElementById('news-list');
    const news = [...(threatData.cccs_alerts || []).map(a => ({ ...a, source: 'cccs' })), ...(threatData.news || [])];
    news.sort((a, b) => new Date(b.published || 0) - new Date(a.published || 0));
    let html = '';
    for (const item of news.slice(0, 25)) {
        const src = (item.source || '').toLowerCase().replace(/\s/g, '');
        const badge = item.source === 'cccs' ? '🇨🇦 CCCS' : item.source;
        html += `<div class="news-item" onclick="window.open('${escapeHtml(item.link)}','_blank')"><div class="news-source ${src}">${badge}</div><div class="news-title">${escapeHtml(item.title)}</div><div class="news-date">${formatDate(item.published)}</div></div>`;
    }
    container.innerHTML = html || '<div class="empty-state" style="padding:16px;font-size:12px">No news</div>';
}

// ─── CVE Detail Panel ───
function selectCve(cveId) {
    selectedCveId = cveId;
    const cve = threatData.cves.find(c => c.id === cveId);
    if (!cve) return;
    hideHoverBubble();
    renderCveTable();
    const container = document.getElementById('detail-content');
    document.getElementById('detail-cve-id').textContent = cve.id;
    const sevClass = cve.cvss_score >= 9 ? 'critical' : cve.cvss_score >= 7 ? 'high' : cve.cvss_score >= 4 ? 'medium' : 'low';
    const score = calcThreatScore(cve);
    const scoreColor = score >= 75 ? 'var(--critical)' : score >= 50 ? 'var(--high)' : score >= 25 ? 'var(--medium)' : 'var(--low)';
    let html = `<div class="detail-section" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <span class="badge badge-${sevClass}" style="font-size:14px;padding:4px 10px">CVSS ${cve.cvss_score.toFixed(1)}</span>
        <span style="font-family:var(--font-mono);font-size:16px;font-weight:700;color:${scoreColor}">${score}/100</span>
        ${cve.epss_score > 0 ? `<span style="font-size:12px;color:var(--epss-high)">EPSS: ${(cve.epss_score*100).toFixed(1)}%</span>` : ''}
        ${cve.is_kev ? '<span class="badge badge-kev">⚠ ACTIVELY EXPLOITED</span>' : ''}
        <button class="btn" onclick="openEducation('${cve.id}')" style="margin-left:auto;font-size:11px">🎓 Learn More</button>
    </div>`;
    html += `<div class="detail-section"><div class="detail-section-title">Description</div><div class="detail-description">${escapeHtml(cve.description || '')}</div></div>`;
    if (cve.affected_products?.length) html += `<div class="detail-section"><div class="detail-section-title">Affected Products</div><div>${cve.affected_products.map(p => `<span class="product-tag">${escapeHtml(p.vendor)} ${escapeHtml(p.product)} ${p.version!=='all'?p.version:''}</span>`).join('')}</div></div>`;
    if (cve.attack_techniques?.length) html += `<div class="detail-section"><div class="detail-section-title">MITRE ATT&CK Techniques</div><div>${cve.attack_techniques.map(t => `<a href="${t.url}" target="_blank" class="attack-technique" style="background:${t.tactic_color}22;color:${t.tactic_color};border:1px solid ${t.tactic_color}44"><strong>${t.id}</strong> ${escapeHtml(t.name)}</a>`).join('')}</div></div>`;
    if (cve.org_responses?.length) html += `<div class="detail-section"><div class="detail-section-title">Who Has Responded</div>${cve.org_responses.map(r => `<div class="org-response"><span class="org-name">${r.org}</span><span class="org-action">${escapeHtml(r.action)} ${r.link ? `<a href="${r.link}" target="_blank" style="color:var(--accent)">[→]</a>` : ''}</span></div>`).join('')}</div>`;
    if (cve.remediation) {
        html += `<div class="detail-section"><div class="detail-section-title">Remediation Steps</div>${cve.remediation.steps.map(s => `<div class="remediation-step">${escapeHtml(s)}</div>`).join('')}</div>`;
    }
    if (cve.sectors?.length) html += `<div class="detail-section"><div class="detail-section-title">🇨🇦 Canada Sector Impact</div><div>${cve.sectors.map(s => `<span class="badge badge-canada" style="margin:2px">${s.icon} ${s.label}</span>`).join('')}</div></div>`;
    const bm = bookmarks[cve.id];
    html += `<div class="detail-section"><div class="detail-section-title">Tracking Status</div><div style="display:flex;gap:6px;flex-wrap:wrap">
        ${['watching','needs_action','patched','not_affected'].map(st => {
            const ic = {watching:'👁️',needs_action:'🔴',patched:'✅',not_affected:'⬜'}; const lb = {watching:'Watching',needs_action:'Needs Action',patched:'Patched',not_affected:'Not Affected'};
            return `<button class="btn ${bm?.status===st?'btn-accent':''}" onclick="setBookmarkStatus('${cve.id}','${st}')" style="font-size:11px">${ic[st]} ${lb[st]}</button>`;
        }).join('')}
        ${bm ? `<button class="btn" onclick="setBookmarkStatus('${cve.id}','remove')" style="font-size:11px;color:var(--critical)">✕ Remove</button>` : ''}
    </div></div>`;
    container.innerHTML = html;
}

// ─── Education Center ───
async function openEducation(cveId) {
    document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.querySelector('[data-view="education"]').classList.add('active');
    document.getElementById('view-education').classList.add('active');
    const container = document.getElementById('education-container');
    container.innerHTML = '<div class="loading"><span class="spinner"></span> Loading education content...</div>';
    try {
        const resp = await fetch(`/api/education/${cveId}`);
        const edu = await resp.json();
        renderEducation(edu);
    } catch (e) { container.innerHTML = `<div class="empty-state">Failed to load education content: ${e.message}</div>`; }
}

function renderEducation(edu) {
    const container = document.getElementById('education-container');
    const score = edu.severity_explained?.threat_score || 0;
    const scoreColor = score >= 75 ? 'var(--critical)' : score >= 50 ? 'var(--high)' : score >= 25 ? 'var(--medium)' : 'var(--low)';
    let html = `<button class="btn edu-back-btn" onclick="switchView(document.querySelector('[data-view=dashboard]'))">← Back to Dashboard</button>
        <div class="edu-header"><h1>🎓 ${escapeHtml(edu.title)}</h1><span style="font-family:var(--font-mono);color:${scoreColor};font-size:24px;font-weight:700">Threat Score: ${score}/100</span></div>`;
    html += `<div class="edu-section"><div class="edu-section-header">📖 ${edu.what_is_it?.heading || 'What Is This?'}</div><div class="edu-section-body">
        <p style="font-size:15px;color:var(--text-primary);margin-bottom:12px"><strong>In Plain English:</strong> ${escapeHtml(edu.what_is_it?.plain_english || '')}</p>
        <p style="margin-top:12px"><strong>Technical Description:</strong> ${escapeHtml(edu.what_is_it?.description || '')}</p></div></div>`;
    if (edu.impact_types?.length) {
        html += `<div class="edu-section"><div class="edu-section-header">💥 What Does This Cause?</div><div class="edu-section-body">`;
        for (const imp of edu.impact_types) {
            const bg = imp.severity === 'critical' ? 'var(--critical-bg)' : imp.severity === 'high' ? 'var(--high-bg)' : 'var(--medium-bg)';
            const col = imp.severity === 'critical' ? 'var(--critical)' : imp.severity === 'high' ? 'var(--high)' : 'var(--medium)';
            html += `<div class="edu-impact-card" style="background:${bg};border-left:3px solid ${col}"><div class="edu-impact-type" style="color:${col}">${escapeHtml(imp.type)}</div><div>${escapeHtml(imp.explanation)}</div></div>`;
        }
        html += `</div></div>`;
    }
    if (edu.why_it_matters?.points?.length) {
        html += `<div class="edu-section"><div class="edu-section-header">⚠️ ${edu.why_it_matters.heading}</div><div class="edu-section-body">`;
        for (const p of edu.why_it_matters.points) html += `<p style="margin-bottom:8px">• ${escapeHtml(p)}</p>`;
        html += `</div></div>`;
    }
    if (edu.who_is_affected) {
        html += `<div class="edu-section"><div class="edu-section-header">🎯 Who Is Affected?</div><div class="edu-section-body">`;
        if (edu.who_is_affected.products?.length) html += `<div style="margin-bottom:12px"><strong>Products:</strong> ${edu.who_is_affected.products.map(p=>`<span class="product-tag">${escapeHtml(p.vendor)} ${escapeHtml(p.product)}</span>`).join(' ')}</div>`;
        if (edu.who_is_affected.affects_your_stack) html += `<div class="badge badge-stack" style="margin-bottom:8px">⚠️ This affects YOUR technology stack (${edu.who_is_affected.stack_matches?.join(', ')})</div>`;
        if (edu.who_is_affected.sectors?.length) html += `<div style="margin-top:8px"><strong>🇨🇦 Canada Sectors:</strong> ${edu.who_is_affected.sectors.map(s=>`<span class="badge badge-canada" style="margin:2px">${s.icon} ${s.label}</span>`).join('')}</div>`;
        html += `</div></div>`;
    }
    if (edu.how_attacks_work?.techniques?.length) {
        html += `<div class="edu-section"><div class="edu-section-header">🗡️ ${edu.how_attacks_work.heading}</div><div class="edu-section-body">`;
        for (const t of edu.how_attacks_work.techniques) html += `<a href="${t.url}" target="_blank" class="attack-technique" style="background:${t.tactic_color}22;color:${t.tactic_color};border:1px solid ${t.tactic_color}44;display:inline-flex;margin-bottom:6px"><strong>${t.id}</strong>&nbsp;${escapeHtml(t.name)} (${escapeHtml(t.tactic)})</a><br>`;
        html += `</div></div>`;
    }
    if (edu.defensive_playbook) {
        html += `<div class="edu-section"><div class="edu-section-header">🛡️ Defensive Playbook</div><div class="edu-section-body">`;
        const pb = edu.defensive_playbook;
        if (pb.immediate_actions?.length) { html += `<div class="edu-playbook-phase"><h4>🔴 Immediate Actions</h4>${pb.immediate_actions.map(s=>`<div class="edu-playbook-step">${escapeHtml(s)}</div>`).join('')}</div>`; }
        if (pb.short_term?.length) { html += `<div class="edu-playbook-phase"><h4>🟠 Short-Term (This Week)</h4>${pb.short_term.map(s=>`<div class="edu-playbook-step">${escapeHtml(s)}</div>`).join('')}</div>`; }
        if (pb.long_term?.length) { html += `<div class="edu-playbook-phase"><h4>🟢 Long-Term Best Practices</h4>${pb.long_term.map(s=>`<div class="edu-playbook-step">${escapeHtml(s)}</div>`).join('')}</div>`; }
        html += `</div></div>`;
    }
    if (edu.org_responses?.length) {
        html += `<div class="edu-section"><div class="edu-section-header">🏛️ Organizational Responses</div><div class="edu-section-body">${edu.org_responses.map(r=>`<div class="org-response"><span class="org-name">${r.org}</span><span class="org-action">${escapeHtml(r.action)} ${r.link?`<a href="${r.link}" target="_blank" style="color:var(--accent)">[→]</a>`:''}</span></div>`).join('')}</div></div>`;
    }
    if (edu.references?.length) {
        html += `<div class="edu-section"><div class="edu-section-header">📚 References & Sources</div><div class="edu-section-body">${edu.references.map(r=>`<div style="margin-bottom:6px"><a href="${r.url}" target="_blank" style="color:var(--accent);font-size:12px">${escapeHtml(r.url)}</a> ${r.tags?.length?`<span style="font-size:10px;color:var(--text-muted)">[${r.tags.join(', ')}]</span>`:''}</div>`).join('')}</div></div>`;
    }
    html += `<div style="text-align:center;margin-top:24px"><button class="btn btn-accent" onclick="generateContent('cve-deep-dive', '${edu.cve_id}')">📄 Generate Report for This CVE</button></div>`;
    container.innerHTML = html;
}

// ─── Threat Briefing ───
async function loadBriefing() {
    const container = document.getElementById('briefing-container');
    container.innerHTML = '<div class="loading"><span class="spinner"></span> Generating threat briefing...</div>';
    try {
        const resp = await fetch('/api/briefing');
        briefingData = await resp.json();
        renderBriefing(briefingData);
    } catch (e) { container.innerHTML = `<div class="empty-state">Failed: ${e.message}</div>`; }
}

function renderBriefing(b) {
    const container = document.getElementById('briefing-container');
    const score = b.threat_score || 0;
    const level = b.threat_level?.level || 'low';
    const scoreColor = score >= 75 ? 'var(--critical)' : score >= 50 ? 'var(--high)' : score >= 25 ? 'var(--medium)' : 'var(--low)';
    let html = `<div class="briefing-header"><h1>📋 Threat Intelligence Briefing</h1><div class="briefing-meta">Generated: ${new Date(b.generated_at).toLocaleString()}</div>
        <div class="briefing-score-hero"><div class="briefing-score-circle" style="color:${scoreColor};border-color:${scoreColor}">${score}</div><div style="text-align:left"><div style="font-size:24px;font-weight:700;text-transform:uppercase;color:${scoreColor}">${level}</div><div style="color:var(--text-muted);font-size:13px">Global Threat Level</div></div></div></div>`;
    html += `<div class="briefing-exec-summary"><strong>Executive Summary:</strong> ${escapeHtml(b.executive_summary)}</div>`;
    for (const [sev, data] of Object.entries(b.severity_breakdown || {})) {
        const colors = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)' };
        const icons = { critical: '🔴', high: '🟠', medium: '🟡' };
        html += `<div class="briefing-section"><div class="briefing-section-header" style="color:${colors[sev]}">${icons[sev]} ${sev.toUpperCase()} SEVERITY (${data.count})</div><div class="briefing-section-body"><p class="briefing-summary">${escapeHtml(data.summary)}</p>`;
        for (const item of (data.items || []).slice(0, 5)) {
            html += `<div class="briefing-cve-item"><span class="badge badge-${sev}" style="min-width:36px;text-align:center">${item.cvss}</span><div><strong style="color:var(--accent);cursor:pointer" onclick="openEducation('${item.id}')">${item.id}</strong> — ${escapeHtml(item.products)}<br><span style="font-size:11px;color:var(--text-muted)">${escapeHtml(item.description)}...</span>${item.flags.length ? `<br>${item.flags.map(f=>`<span style="font-size:10px">${f}</span>`).join(' · ')}` : ''}</div></div>`;
        }
        html += `</div></div>`;
    }
    if (b.canada_exposure?.length) {
        html += `<div class="briefing-section"><div class="briefing-section-header">🇨🇦 Canada Sector Exposure</div><div class="briefing-section-body">`;
        for (const s of b.canada_exposure) html += `<div style="padding:6px 0;border-bottom:1px solid rgba(42,54,84,0.3)">${s.icon} <strong>${s.sector}</strong> — <span class="badge badge-${s.level}">${s.level.toUpperCase()}</span> (${s.cve_count} CVEs)</div>`;
        html += `</div></div>`;
    }
    html += `<div class="briefing-section"><div class="briefing-section-header">🔒 Ransomware Activity</div><div class="briefing-section-body"><p><strong>${b.ransomware?.total_victims || 0}</strong> recent victims tracked. <strong>${b.ransomware?.canadian_victims || 0}</strong> Canadian.</p>`;
    if (b.ransomware?.top_groups?.length) { html += `<p style="margin-top:8px"><strong>Most Active Groups:</strong></p>`; for (const g of b.ransomware.top_groups) html += `<div style="padding:4px 0">${escapeHtml(g.name)}: <strong>${g.count}</strong> victims</div>`; }
    html += `</div></div>`;
    html += `<div class="briefing-section"><div class="briefing-section-header">✅ Key Recommendations</div><div class="briefing-section-body"><ul class="briefing-recs">${(b.key_recommendations||[]).map(r=>`<li>✓ ${escapeHtml(r)}</li>`).join('')}</ul></div></div>`;
    html += `<div class="briefing-actions"><button class="btn btn-accent" onclick="generateContent('executive-brief')">📄 Export as PDF</button><button class="btn" onclick="generateContent('weekly-digest')">📰 Weekly Digest Format</button></div>`;
    container.innerHTML = html;
}

// ─── Content Generator ───
async function generateContent(type, cveId) {
    const output = document.getElementById('content-output');
    output.style.display = 'block';
    output.innerHTML = '<div class="loading"><span class="spinner"></span> Generating content...</div>';
    if (!document.getElementById('view-content').classList.contains('active')) {
        document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        document.querySelector('[data-view="content"]').classList.add('active');
        document.getElementById('view-content').classList.add('active');
    }
    try {
        if (!briefingData) { const resp = await fetch('/api/briefing'); briefingData = await resp.json(); }
        const b = briefingData;
        let title = '', body = '';
        const date = new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
        if (type === 'executive-brief') { title = 'Executive Threat Brief'; body = buildExecutiveBrief(b, date); }
        else if (type === 'sector-report') { title = 'Canada Sector Impact Report'; body = buildSectorReport(b, date); }
        else if (type === 'ransomware-intel') { title = 'Ransomware Intelligence Summary'; body = buildRansomwareReport(b, date); }
        else if (type === 'defensive-playbook') { title = 'Defensive Playbook'; body = buildDefensivePlaybook(b, date); }
        else if (type === 'weekly-digest') { title = 'Weekly Threat Digest'; body = buildWeeklyDigest(b, date); }
        else if (type === 'cve-deep-dive') { title = `CVE Deep Dive: ${cveId}`; const edu = await (await fetch(`/api/education/${cveId}`)).json(); body = buildCveDeepDive(edu, date); }
        output.innerHTML = `<div class="content-output"><div class="content-output-header"><h3>${title}</h3><div><button class="btn" onclick="window.print()">🖨️ Print / PDF</button></div></div><div class="content-output-body" id="printable-content">${body}</div></div>`;
        showToast('success', `${title} generated successfully.`);
    } catch (e) { output.innerHTML = `<div class="empty-state">Generation failed: ${e.message}</div>`; }
}

function buildExecutiveBrief(b, date) {
    let h = `<h2>🛡️ Cybersecurity Threat Intelligence Brief</h2><p><strong>Date:</strong> ${date} | <strong>Threat Level:</strong> <span style="color:${b.threat_score>=75?'var(--critical)':b.threat_score>=50?'var(--high)':'var(--medium)'};font-weight:700">${(b.threat_level?.level||'').toUpperCase()} (${b.threat_score}/100)</span></p><hr>`;
    h += `<h3>Executive Summary</h3><p>${escapeHtml(b.executive_summary)}</p>`;
    h += `<h3>Severity Breakdown</h3>`;
    for (const [sev, data] of Object.entries(b.severity_breakdown || {})) {
        h += `<h3 style="text-transform:capitalize">${sev} (${data.count})</h3><p>${escapeHtml(data.summary)}</p>`;
        if (data.items?.length) { h += '<ul>'; for (const i of data.items.slice(0,5)) h += `<li><strong>${i.id}</strong> (CVSS ${i.cvss}) — ${escapeHtml(i.products)}: ${escapeHtml(i.description)}...</li>`; h += '</ul>'; }
    }
    h += `<h3>Key Recommendations</h3><ul>${(b.key_recommendations||[]).map(r=>`<li>${escapeHtml(r)}</li>`).join('')}</ul>`;
    h += `<hr><p style="font-size:11px;color:var(--text-muted)">Generated by CyberSOC Dashboard · ${date}</p>`;
    return h;
}
function buildSectorReport(b, date) {
    let h = `<h2>🇨🇦 Canada Critical Infrastructure — Sector Impact Report</h2><p><strong>Date:</strong> ${date}</p><hr><p>Analysis of how current cybersecurity threats impact Canada's critical infrastructure sectors, as defined by the National Cyber Threat Assessment 2025-2026.</p>`;
    for (const s of (b.canada_exposure || [])) h += `<h3>${s.icon} ${s.sector} — ${s.level.toUpperCase()}</h3><p><strong>${s.cve_count}</strong> vulnerabilities affecting this sector. Risk level: <strong>${s.level}</strong>.</p>`;
    h += `<h3>Recommendations for Canadian Organizations</h3><ul>${(b.key_recommendations||[]).map(r=>`<li>${escapeHtml(r)}</li>`).join('')}</ul>`;
    return h;
}
function buildRansomwareReport(b, date) {
    let h = `<h2>🔒 Ransomware Intelligence Summary</h2><p><strong>Date:</strong> ${date}</p><hr><p><strong>${b.ransomware?.total_victims||0}</strong> ransomware victims documented. <strong>${b.ransomware?.canadian_victims||0}</strong> are Canadian organizations.</p>`;
    h += `<h3>Most Active Ransomware Groups</h3><ul>`;
    for (const g of (b.ransomware?.top_groups||[])) h += `<li><strong>${escapeHtml(g.name)}</strong> — ${g.count} victims</li>`;
    h += `</ul>`;
    if (b.ransomware?.canadian_targets?.length) { h += `<h3>🇨🇦 Canadian Targets</h3><ul>`; for (const t of b.ransomware.canadian_targets) h += `<li><strong>${escapeHtml(t.name)}</strong> — Group: ${escapeHtml(t.group)}</li>`; h += '</ul>'; }
    h += `<h3>Defensive Measures</h3><ul><li>Maintain offline, tested backups</li><li>Enable MFA on all accounts</li><li>Segment networks to contain lateral movement</li><li>Implement EDR on all endpoints</li><li>Train staff on phishing recognition</li></ul>`;
    return h;
}
function buildDefensivePlaybook(b, date) {
    let h = `<h2>🛡️ Defensive Playbook — Current Threat Response</h2><p><strong>Date:</strong> ${date} | Based on ${b.severity_breakdown?.critical?.count||0} critical and ${b.severity_breakdown?.high?.count||0} high-severity CVEs</p><hr>`;
    h += `<h3>🔴 Immediate Actions (Next 24-48 Hours)</h3><ul>`;
    for (const i of (b.severity_breakdown?.critical?.items||[]).slice(0,5)) h += `<li><strong>${i.id}</strong> — ${escapeHtml(i.products)}: ${(i.remediation||[]).map(r=>escapeHtml(r)).join('; ') || 'Apply vendor patches'}</li>`;
    h += `</ul>`;
    h += `<h3>🟠 Short-Term Actions (This Week)</h3><ul><li>Scan all systems for affected product versions</li><li>Review network logs for indicators of compromise</li><li>Schedule emergency patch window for critical CVEs</li><li>Test patches in staging before production</li></ul>`;
    h += `<h3>🟢 Long-Term Best Practices</h3><ul>${(b.key_recommendations||[]).map(r=>`<li>${escapeHtml(r)}</li>`).join('')}</ul>`;
    return h;
}
function buildWeeklyDigest(b, date) {
    let h = `<h2>📰 Weekly Cybersecurity Threat Digest</h2><p><strong>Week of:</strong> ${date}</p><hr>`;
    h += `<p style="font-size:15px">${escapeHtml(b.executive_summary)}</p>`;
    h += `<h3>Top Headlines</h3><ul>`;
    for (const n of (b.news_highlights||[]).slice(0,8)) h += `<li><strong>[${n.source}]</strong> ${escapeHtml(n.title)}</li>`;
    h += `</ul>`;
    h += `<h3>Critical Vulnerabilities This Week</h3><ul>`;
    for (const i of (b.severity_breakdown?.critical?.items||[]).slice(0,5)) h += `<li><strong>${i.id}</strong> (CVSS ${i.cvss}, EPSS ${i.epss_pct}%) — ${escapeHtml(i.products)}</li>`;
    h += `</ul>`;
    return h;
}
function buildCveDeepDive(edu, date) {
    let h = `<h2>🔍 CVE Deep Dive: ${edu.cve_id}</h2><p><strong>Date:</strong> ${date} | <strong>Threat Score:</strong> ${edu.severity_explained?.threat_score}/100</p><hr>`;
    h += `<h3>What Is This Vulnerability?</h3><p>${escapeHtml(edu.what_is_it?.plain_english||'')}</p><p><em>Technical:</em> ${escapeHtml(edu.what_is_it?.description||'')}</p>`;
    if (edu.impact_types?.length) { h += '<h3>Impact Analysis</h3>'; for (const i of edu.impact_types) h += `<p><strong>${escapeHtml(i.type)}:</strong> ${escapeHtml(i.explanation)}</p>`; }
    if (edu.why_it_matters?.points?.length) { h += '<h3>Customer & Partner Impact</h3><ul>'; for (const p of edu.why_it_matters.points) h += `<li>${escapeHtml(p)}</li>`; h += '</ul>'; }
    if (edu.defensive_playbook) { h += '<h3>Defensive Playbook</h3>'; for (const s of (edu.defensive_playbook.immediate_actions||[])) h += `<p>🔴 ${escapeHtml(s)}</p>`; for (const s of (edu.defensive_playbook.short_term||[])) h += `<p>🟠 ${escapeHtml(s)}</p>`; }
    return h;
}

// ─── Filtering & Sorting ───
function toggleFilter(el) {
    const sev = el.dataset.severity, fil = el.dataset.filter;
    if (sev) { el.classList.toggle('active'); activeFilters.severity = el.classList.contains('active') ? [...activeFilters.severity, sev].filter((v,i,a)=>a.indexOf(v)===i) : activeFilters.severity.filter(s=>s!==sev); }
    else if (fil) { activeFilters[fil] = !activeFilters[fil]; el.classList.toggle('active', activeFilters[fil]); }
    applyFilters();
}
function setTimeRange(el) { document.querySelectorAll('.time-range button').forEach(b=>b.classList.remove('active')); el.classList.add('active'); activeFilters.days = parseInt(el.dataset.days); applyFilters(); }
function applyFilters() { activeFilters.search = document.getElementById('search-input').value; renderCveTable(); }
function sortTable(column) {
    if (currentSort.column === column) currentSort.direction = currentSort.direction === 'desc' ? 'asc' : 'desc';
    else { currentSort.column = column; currentSort.direction = 'desc'; }
    renderCveTable();
}
function switchTab(el) { document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active')); el.classList.add('active'); currentTab = el.dataset.tab; renderCveTable(); }

// ─── Bookmarks ───
async function toggleBookmark(cveId) { await setBookmarkStatus(cveId, bookmarks[cveId] ? 'remove' : 'watching'); }
async function setBookmarkStatus(cveId, status) {
    try {
        const r = await fetch('/api/bookmark', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({cve_id:cveId,status}) });
        bookmarks = (await r.json()).bookmarks || {};
        renderCveTable();
        if (selectedCveId === cveId) selectCve(cveId);
        showToast('success', status === 'remove' ? `Removed ${cveId} from watchlist.` : `${cveId} marked as ${status.replace('_', ' ')}.`);
    } catch(e) { console.error('Bookmark error:', e); showToast('error', 'Failed to update bookmark.'); }
}

// ─── Export ───
function exportCSV() {
    if (!threatData?.cves) return;
    const cves = getFilteredCves();
    const headers = ['CVE ID', 'CVSS Score', 'EPSS Score', 'Threat Score', 'Is KEV', 'Affects Stack', 'Products', 'Description'];
    const rows = cves.map(c => [
        c.id,
        c.cvss_score.toFixed(1),
        (c.epss_score * 100).toFixed(1) + '%',
        calcThreatScore(c),
        c.is_kev ? 'Yes' : 'No',
        c.affects_my_stack ? 'Yes' : 'No',
        (c.affected_products || []).map(p => `${p.vendor} ${p.product}`).join('; '),
        `"${(c.description || '').replace(/"/g, '""').substring(0, 200)}"`,
    ]);
    const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
    downloadFile(csv, `cybersoc-cves-${new Date().toISOString().split('T')[0]}.csv`, 'text/csv');
    showToast('success', `Exported ${cves.length} CVEs as CSV.`);
}

function exportJSON() {
    if (!threatData) return;
    const json = JSON.stringify(threatData, null, 2);
    downloadFile(json, `cybersoc-data-${new Date().toISOString().split('T')[0]}.json`, 'application/json');
    showToast('success', 'Full threat data exported as JSON.');
}

function downloadFile(content, filename, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click();
    document.body.removeChild(a); URL.revokeObjectURL(url);
}

// ─── Settings ───
function initSettingsView() {
    // Load current config and populate fields
    fetch('/api/config').then(r => r.json()).then(config => {
        loadSettingsFromConfig(config);
    });
}

function loadSettingsFromConfig(config) {
    // Populate tech stack tags
    const stackContainer = document.getElementById('stack-tags');
    if (!stackContainer) return;
    const stack = config.tech_stack || [];
    stackContainer.innerHTML = stack.map(tag =>
        `<span class="tag-item">${escapeHtml(tag)}<button onclick="removeStackTag('${escapeHtml(tag)}')">×</button></span>`
    ).join('');

    // Populate sectors
    const sectorCheckboxes = document.querySelectorAll('#sector-checkboxes input[type="checkbox"]');
    const sectors = config.sectors_of_interest || [];
    sectorCheckboxes.forEach(cb => {
        cb.checked = sectors.includes(cb.value);
    });

    // Populate API key
    const keyInput = document.getElementById('ransomware-key');
    if (keyInput && config.ransomware_api_key) {
        keyInput.value = config.ransomware_api_key;
    }
}

function addStackTag() {
    const input = document.getElementById('stack-input');
    const tag = input.value.trim().toLowerCase();
    if (!tag) return;
    input.value = '';
    const container = document.getElementById('stack-tags');
    // Check for duplicates
    if (container.querySelector(`[data-tag="${tag}"]`)) {
        showToast('warning', `"${tag}" is already in your stack.`);
        return;
    }
    const span = document.createElement('span');
    span.className = 'tag-item';
    span.dataset.tag = tag;
    span.innerHTML = `${escapeHtml(tag)}<button onclick="removeStackTag('${escapeHtml(tag)}')">×</button>`;
    container.appendChild(span);
}

function removeStackTag(tag) {
    const container = document.getElementById('stack-tags');
    const items = container.querySelectorAll('.tag-item');
    items.forEach(item => {
        if (item.textContent.replace('×', '').trim() === tag) {
            item.remove();
        }
    });
}

async function saveSettings() {
    const stackTags = Array.from(document.querySelectorAll('#stack-tags .tag-item')).map(el => el.textContent.replace('×', '').trim());
    const sectors = Array.from(document.querySelectorAll('#sector-checkboxes input:checked')).map(cb => cb.value);
    const apiKey = document.getElementById('ransomware-key')?.value || null;
    const refreshInterval = parseInt(document.getElementById('refresh-interval')?.value || 300000);

    const config = {
        tech_stack: stackTags,
        sectors_of_interest: sectors,
        ransomware_api_key: apiKey,
    };

    try {
        await fetch('/api/config', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(config),
        });
        setAutoRefresh(refreshInterval);
        showToast('success', 'Settings saved successfully!');
        // Reload data with new config
        setTimeout(loadData, 500);
    } catch (e) {
        showToast('error', 'Failed to save settings.');
    }
}

function resetSettings() {
    if (!confirm('Reset all settings to defaults? This will clear your tech stack customizations.')) return;
    const defaults = {
        tech_stack: ["apple","macos","mac_os","darwin","safari","webkit","google","chrome","chromium","v8","mozilla","firefox","microsoft","office","teams","onedrive","outlook","zoom","slack","discord","spotify","docker","python","node.js","npm","git","openssl","curl","wget","ssh","openssh","aws","azure","gcp"],
        sectors_of_interest: ["energy","healthcare","finance","transportation","water","manufacturing"],
        ransomware_api_key: null,
    };
    fetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(defaults),
    }).then(() => {
        showToast('success', 'Settings reset to defaults.');
        initSettingsView();
    });
}

function exportConfig() {
    fetch('/api/config').then(r => r.json()).then(config => {
        downloadFile(JSON.stringify(config, null, 2), 'cybersoc-config.json', 'application/json');
        showToast('success', 'Configuration exported.');
    });
}

function importConfig(event) {
    const file = event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async (e) => {
        try {
            const config = JSON.parse(e.target.result);
            await fetch('/api/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(config),
            });
            showToast('success', 'Configuration imported successfully.');
            initSettingsView();
            loadData();
        } catch (err) {
            showToast('error', 'Invalid configuration file.');
        }
    };
    reader.readAsText(file);
    event.target.value = '';
}

// ─── Keyboard Shortcuts ───
function initKeyboardShortcuts() {
    document.addEventListener('keydown', (e) => {
        // Don't trigger shortcuts when typing in inputs
        if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') {
            if (e.key === 'Escape') e.target.blur();
            return;
        }

        switch (e.key) {
            case '?':
                e.preventDefault();
                toggleShortcutsModal();
                break;
            case '1': switchToView('dashboard'); break;
            case '2': switchToView('briefing'); break;
            case '3': switchToView('education'); break;
            case '4': switchToView('content'); break;
            case '5': switchToView('settings'); break;
            case '/':
                e.preventDefault();
                switchToView('dashboard');
                document.getElementById('search-input')?.focus();
                break;
            case 'r': case 'R':
                if (!e.ctrlKey && !e.metaKey) { e.preventDefault(); refreshData(); }
                break;
            case 'e': case 'E':
                if (!e.ctrlKey && !e.metaKey) { e.preventDefault(); exportCSV(); }
                break;
            case 'Escape':
                closeShortcutsModal();
                selectedCveId = null;
                renderCveTable();
                document.getElementById('detail-content').innerHTML = '<div class="empty-state">Click a CVE to view details.</div>';
                break;
        }
    });
}

function toggleShortcutsModal() {
    const modal = document.getElementById('shortcuts-modal');
    modal.style.display = modal.style.display === 'none' ? 'flex' : 'none';
}

function closeShortcutsModal() {
    document.getElementById('shortcuts-modal').style.display = 'none';
}

// ─── Toast Notifications ───
function showToast(type, message, duration = 4000) {
    const container = document.getElementById('toast-container');
    const icons = { success: '✅', error: '❌', warning: '⚠️', info: 'ℹ️' };
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `
        <span class="toast-icon">${icons[type] || 'ℹ️'}</span>
        <span class="toast-message">${escapeHtml(message)}</span>
        <button class="toast-close" onclick="dismissToast(this.parentElement)">✕</button>
        <div class="toast-progress" style="width:100%"></div>
    `;
    container.appendChild(toast);
    // Animate progress bar
    const progress = toast.querySelector('.toast-progress');
    requestAnimationFrame(() => {
        progress.style.transitionDuration = duration + 'ms';
        progress.style.width = '0%';
    });
    // Auto-dismiss
    setTimeout(() => dismissToast(toast), duration);
}

function dismissToast(toast) {
    if (!toast || !toast.parentElement) return;
    toast.classList.add('removing');
    setTimeout(() => toast.remove(), 300);
}

// ─── Utilities ───
function escapeHtml(s) { if (!s) return ''; const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }
function formatDate(ds) {
    if (!ds) return ''; try { const d = new Date(ds); if (isNaN(d)) return ds; const diff = Date.now()-d;
    if (diff<3600000) return `${Math.floor(diff/60000)}m ago`; if (diff<86400000) return `${Math.floor(diff/3600000)}h ago`; if (diff<604800000) return `${Math.floor(diff/86400000)}d ago`;
    return d.toLocaleDateString('en-US',{month:'short',day:'numeric'}); } catch(e) { return ds; }
}
