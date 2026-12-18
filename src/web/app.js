/* NEST Enterprise NOC Console Controller */

(function () {
  'use strict';

  const TOPOLOGY_HOSTS = {
    '10.10.10.1': { name: 'Ryu SDN Controller', role: 'Control Plane OpenFlow 1.3 Master', defaultProtected: true },
    '10.0.0.1': { name: 'Web Server h1', role: 'Primary HTTP Service Endpoint', defaultProtected: true },
    '10.0.0.4': { name: 'Database h4', role: 'Primary Storage & iperf3 Server', defaultProtected: true },
    '10.0.0.2': { name: 'Office Client h2', role: 'Standard Enterprise Workstation', defaultProtected: false },
    '10.10.10.3': { name: 'Mint Desktop', role: 'Linux Mint Endpoint VM', defaultProtected: false },
    '10.0.0.3': { name: 'Load Host', role: 'Monitored Segment Host', defaultProtected: false },
    '10.10.10.2': { name: 'External / Test', role: 'External Test & Kali Segment Node', defaultProtected: false },
  };

  const FEATURE_DESCRIPTIONS = {
    syn_ratio: 'Share of incomplete TCP handshakes; spikes sharply during TCP SYN flood attacks.',
    unique_dst_ports: 'Distinct destination ports contacted by one source host within the 3s window.',
    pkt_rate: 'Packets per second transmitted by the source host across active flows.',
    byte_rate: 'Total data throughput in bytes per second across the monitoring interval.',
    mean_pkt_size: 'Average packet size in bytes; small uniform frames often signal scans or SYN floods.',
    flow_count: 'Concurrent network session tuples opened by the source host.',
  };

  const state = {
    activeView: 'overview',
    theme: localStorage.getItem('nest_theme') || 'light',
    token: localStorage.getItem('sdn_jwt_token') || '',
    user: null,
    dashboard: null,
    modelsData: null,
    robustness: null,
    audits: [],
    history: {
      flows: [],
      total: 0,
      limit: 25,
      offset: 0,
      action: '',
      search: '',
    },
    selectedHostIp: '10.0.0.3',
    selectedFlow: null,
    pinnedFlowId: null,
    lastSyncedMs: null,
    syncError: false,
    isSyncing: false,
    confirmCallback: null,
  };

  let telemetryChart = null;
  let searchDebounceTimer = null;

  // ---------------------------------------------------------------------------
  // Utilities & Safe DOM Helpers
  // ---------------------------------------------------------------------------
  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatTimestamp(isoStr) {
    if (!isoStr) return '--';
    try {
      const d = new Date(isoStr);
      if (Number.isNaN(d.getTime())) return String(isoStr);
      return d.toLocaleString(undefined, {
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      });
    } catch (_) {
      return String(isoStr);
    }
  }

  function formatShortTime(isoStr) {
    if (!isoStr) return '--:--:--';
    try {
      const d = new Date(isoStr);
      if (Number.isNaN(d.getTime())) return String(isoStr).slice(0, 8);
      return d.toLocaleTimeString(undefined, {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      });
    } catch (_) {
      return String(isoStr).slice(0, 8);
    }
  }

  function showToast(title, message, variant = 'info') {
    const container = document.getElementById('toastContainer');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast toast-${variant}`;
    toast.innerHTML = `
      <div>
        <div class="toast-title">${escapeHtml(title)}</div>
        <div class="toast-body">${escapeHtml(message)}</div>
      </div>
      <button type="button" class="btn btn-sm" aria-label="Dismiss notification">Close</button>
    `;
    toast.querySelector('button').addEventListener('click', () => toast.remove());
    container.appendChild(toast);

    setTimeout(() => {
      if (toast.parentNode) toast.remove();
    }, 5200);
  }

  function authHeaders(extra = {}) {
    const h = { 'Content-Type': 'application/json', ...extra };
    if (state.token) {
      h.Authorization = `Bearer ${state.token}`;
    }
    return h;
  }

  async function apiFetch(url, options = {}) {
    const opts = { ...options };
    opts.headers = authHeaders(options.headers || {});
    const res = await fetch(url, opts);
    let data = null;
    const ctype = res.headers.get('content-type') || '';
    if (ctype.includes('application/json')) {
      data = await res.json().catch(() => null);
    } else {
      data = await res.text().catch(() => '');
    }

    if (!res.ok) {
      const detail = (data && typeof data === 'object' && data.detail) ? data.detail : `Request failed (HTTP ${res.status})`;
      if (res.status === 401) {
        clearAuthSession(false);
        showToast('Authentication Required', 'Sign in with an Admin JWT to perform firewall or history modifications.', 'warning');
        openAuthModal();
      } else if (res.status === 403) {
        showToast('RBAC Policy: 403 Forbidden', detail, 'warning');
      } else if (res.status === 400) {
        showToast('Policy Rejected (HTTP 400)', detail, 'error');
      } else {
        showToast(`Error (HTTP ${res.status})`, detail, 'error');
      }
      const err = new Error(detail);
      err.status = res.status;
      throw err;
    }

    return data;
  }

  // ---------------------------------------------------------------------------
  // Theme, Sidebar & Orientation Controls
  // ---------------------------------------------------------------------------
  function applyTheme(theme) {
    const resolved = theme === 'dark' ? 'dark' : 'light';
    state.theme = resolved;
    localStorage.setItem('nest_theme', resolved);
    document.documentElement.setAttribute('data-theme', resolved);

    const sun = document.getElementById('themeIconSun');
    const moon = document.getElementById('themeIconMoon');
    if (sun && moon) {
      sun.classList.toggle('hidden', resolved === 'light');
      moon.classList.toggle('hidden', resolved === 'dark');
    }

    if (telemetryChart) {
      updateChartTheme(telemetryChart);
      telemetryChart.update('none');
    }
  }

  function applyOrientationState() {
    const dismissed = localStorage.getItem('nest_orientation_dismissed') === '1';
    const card = document.getElementById('orientationCard');
    if (card) card.classList.toggle('hidden', dismissed);
  }

  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
    });
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    toggleMobileSidebar(false);

    if (viewName === 'history') {
      fetchHistoryFlows();
    } else if (viewName === 'audit') {
      fetchAuditHistory();
      fetchRobustness();
    } else if (viewName === 'xai') {
      renderXaiView();
      fetchModels();
    }
  }

  window.toggleMobileSidebar = function toggleMobileSidebar(forceOpen) {
    const sidebar = document.getElementById('appSidebar');
    const backdrop = document.getElementById('sidebarBackdrop');
    if (!sidebar || !backdrop) return;
    const next = typeof forceOpen === 'boolean' ? forceOpen : !sidebar.classList.contains('mobile-open');
    sidebar.classList.toggle('mobile-open', next);
    backdrop.classList.toggle('mobile-open', next);
  };

  // ---------------------------------------------------------------------------
  // Authentication State & Modal
  // ---------------------------------------------------------------------------
  function updateAuthUi() {
    const labelEl = document.getElementById('roleAuthText');
    const banner = document.getElementById('authSignedInBanner');
    const summary = document.getElementById('authSignedInSummary');

    if (state.user) {
      const roleCap = state.user.role === 'admin' ? 'Admin' : 'Analyst';
      if (labelEl) labelEl.textContent = `${state.user.username} · ${roleCap}`;
      if (banner && summary) {
        banner.classList.remove('hidden');
        summary.textContent = `Signed in as ${state.user.username} (${roleCap})`;
      }
    } else {
      if (labelEl) labelEl.textContent = 'Guest · Sign In';
      if (banner) banner.classList.add('hidden');
    }
  }

  function clearAuthSession(notify = true) {
    state.token = '';
    state.user = null;
    localStorage.removeItem('sdn_jwt_token');
    updateAuthUi();
    if (notify) showToast('Signed Out', 'Session JWT cleared.', 'info');
  }

  async function verifyStoredSession() {
    if (!state.token) {
      state.user = null;
      updateAuthUi();
      return;
    }
    try {
      const res = await fetch('/api/auth/me', { headers: authHeaders() });
      if (res.ok) {
        state.user = await res.json();
      } else {
        state.token = '';
        state.user = null;
        localStorage.removeItem('sdn_jwt_token');
      }
    } catch (_) {
      // Keep token on transient network outage
    }
    updateAuthUi();
  }

  function openAuthModal() {
    const modal = document.getElementById('authModal');
    const err = document.getElementById('authErrorMsg');
    if (err) err.textContent = '';
    if (modal) modal.classList.remove('hidden');
  }

  function closeAuthModal() {
    const modal = document.getElementById('authModal');
    if (modal) modal.classList.add('hidden');
  }

  async function submitAuth(mode) {
    const username = document.getElementById('authUsername').value.trim();
    const password = document.getElementById('authPassword').value;
    const fullName = document.getElementById('authFullName').value.trim() || username;
    const email = document.getElementById('authEmail').value.trim() || `${username}@sdnlab.local`;
    const errBox = document.getElementById('authErrorMsg');

    if (!username || !password) {
      errBox.textContent = 'Username and password are required.';
      return;
    }

    const endpoint = mode === 'register' ? '/api/auth/register' : '/api/auth/login';
    const body = mode === 'register'
      ? { username, password, full_name: fullName, email, role: 'analyst' }
      : { username, password };

    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        errBox.textContent = data.detail || 'Authentication failed';
        return;
      }
      state.token = data.access_token;
      state.user = data.user;
      localStorage.setItem('sdn_jwt_token', state.token);
      updateAuthUi();
      closeAuthModal();
      showToast('Authenticated', `Signed in as ${data.user.username} (${data.user.role}).`, 'success');
      refreshAll(false);
    } catch (_) {
      errBox.textContent = 'Unable to reach authentication service.';
    }
  }

  // ---------------------------------------------------------------------------
  // Confirmation Modal
  // ---------------------------------------------------------------------------
  function openConfirmModal(title, message, onProceed) {
    document.getElementById('confirmModalTitle').textContent = title;
    document.getElementById('confirmModalMessage').textContent = message;
    state.confirmCallback = onProceed;
    document.getElementById('confirmModal').classList.remove('hidden');
  }

  function closeConfirmModal() {
    state.confirmCallback = null;
    document.getElementById('confirmModal').classList.add('hidden');
  }

  // ---------------------------------------------------------------------------
  // Data Fetching (Non-Destructive Polling)
  // ---------------------------------------------------------------------------
  async function fetchDashboard() {
    const res = await fetch('/api/dashboard');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    state.dashboard = data;

    if (!state.selectedFlow && Array.isArray(data.recent_flows) && data.recent_flows.length > 0) {
      state.selectedFlow = data.recent_flows[0];
    } else if (state.pinnedFlowId !== null && Array.isArray(data.recent_flows)) {
      const updatedPinned = data.recent_flows.find((f) => f.id === state.pinnedFlowId);
      if (updatedPinned) state.selectedFlow = updatedPinned;
    }

    renderDashboard();
  }

  async function fetchHistoryFlows() {
    const h = state.history;
    const params = new URLSearchParams({
      limit: String(h.limit),
      offset: String(h.offset),
      action: h.action,
      search: h.search,
    });
    const res = await fetch(`/api/history/flows?${params.toString()}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    h.flows = data.flows || [];
    h.total = Number(data.total || 0);
    renderHistoryTable(data.storage_mode);
  }

  async function fetchModels() {
    const res = await fetch('/api/models');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.modelsData = await res.json();
    renderModelsBenchmark();
  }

  async function fetchRobustness() {
    const res = await fetch('/api/robustness');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.robustness = await res.json();
    renderRobustness();
  }

  async function fetchAuditHistory() {
    const res = await fetch('/api/history/audit?limit=100');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    state.audits = data.logs || [];
    renderAuditTable();
  }

  async function refreshAll(includeSecondary = false) {
    if (state.isSyncing) return;
    state.isSyncing = true;
    try {
      const tasks = [fetchDashboard()];
      if (state.activeView === 'history' || includeSecondary) {
        tasks.push(fetchHistoryFlows());
      }
      if (state.activeView === 'audit' || includeSecondary) {
        tasks.push(fetchAuditHistory(), fetchRobustness());
      }
      if (state.activeView === 'xai' || includeSecondary) {
        tasks.push(fetchModels());
      }
      if (!state.robustness) {
        tasks.push(fetchRobustness());
      }
      await Promise.allSettled(tasks);
      state.lastSyncedMs = Date.now();
      state.syncError = false;
    } catch (_) {
      state.syncError = true;
    } finally {
      state.isSyncing = false;
      updateSyncAgeLabel();
    }
  }

  function updateSyncAgeLabel() {
    const el = document.getElementById('syncAgeLabel');
    if (!el) return;
    if (state.syncError) {
      el.textContent = 'Sync delayed';
      return;
    }
    if (!state.lastSyncedMs) {
      el.textContent = 'Syncing...';
      return;
    }
    const sec = Math.max(0, Math.floor((Date.now() - state.lastSyncedMs) / 1000));
    el.textContent = `Last synced ${sec}s ago`;
  }

  // ---------------------------------------------------------------------------
  // Rendering: Top Header, KPIs, Topology Schematic & Host Drawer
  // ---------------------------------------------------------------------------
  function getRuleMap() {
    const rules = (state.dashboard && state.dashboard.firewall_rules) || [];
    const byIp = {};
    rules.forEach((r) => {
      if (!byIp[r.target_ip]) byIp[r.target_ip] = r;
    });
    return byIp;
  }

  function isProtectedHost(ip) {
    const protectedList = (state.dashboard && state.dashboard.runtime_context && state.dashboard.runtime_context.protected_hosts) || [];
    if (protectedList.includes(ip)) return true;
    const rule = getRuleMap()[ip];
    if (rule && rule.is_protected) return true;
    return Boolean(TOPOLOGY_HOSTS[ip] && TOPOLOGY_HOSTS[ip].defaultProtected);
  }

  function renderDashboard() {
    const d = state.dashboard;
    if (!d) return;
    const ctx = d.runtime_context || {};
    const stats = d.stats || {};
    const rules = d.firewall_rules || [];
    const flows = d.recent_flows || [];

    // Header status pills
    const blockedTotal = Number(ctx.active_quarantines || 0) + Number(ctx.active_rate_limits || 0);
    const pillHealth = document.getElementById('pillHealth');
    const pillHealthText = document.getElementById('pillHealthText');
    if (blockedTotal > 0) {
      pillHealth.className = 'pill pill-danger';
      pillHealthText.textContent = `Threat Contained (${blockedTotal} enforced)`;
    } else {
      pillHealth.className = 'pill pill-healthy';
      pillHealthText.textContent = 'Network Healthy';
    }

    const pillRuntime = document.getElementById('pillRuntime');
    const pillRuntimeText = document.getElementById('pillRuntimeText');
    const isLive = ctx.deployment_mode === 'LIVE_OPENFLOW';
    pillRuntime.className = isLive ? 'pill pill-healthy' : 'pill pill-neutral';
    pillRuntimeText.textContent = isLive ? 'Live OpenFlow 1.3 Switch' : 'Simulation Sandbox (Safe Demo)';
    pillRuntime.title = isLive
      ? 'Connected to live Open vSwitch bridge s1 over OpenFlow 1.3.'
      : 'Safe Simulation Sandbox: traffic tests and rules execute against simulated lab flows without altering your personal network.';

    const pillStorage = document.getElementById('pillStorage');
    const pillStorageText = document.getElementById('pillStorageText');
    const isCloud = ctx.storage_mode === 'supabase_cloud';
    pillStorage.className = isCloud ? 'pill pill-accent' : 'pill pill-warning';
    pillStorageText.textContent = isCloud ? 'Supabase Cloud Synced' : 'Local SQLite';

    // Model selector sync (only when not actively focused)
    const modelSel = document.getElementById('modelSelect');
    if (modelSel && document.activeElement !== modelSel && d.active_model) {
      modelSel.value = d.active_model;
    }

    // Sidebar badges & control-plane metrics
    const navFlows = document.getElementById('navFlowsBadge');
    const navRules = document.getElementById('navRulesBadge');
    if (navFlows) navFlows.textContent = String(ctx.total_flows ?? d.total_flows ?? 0);
    const customRuleCount = rules.filter((r) => !r.is_protected).length;
    if (navRules) navRules.textContent = String(customRuleCount);

    if (stats.control_plane) {
      document.getElementById('cpCpu').textContent = `${stats.control_plane.controller_cpu_pct}%`;
      document.getElementById('cpRam').textContent = `${stats.control_plane.controller_ram_mb} MB`;
      document.getElementById('cpFlows').textContent = String(stats.control_plane.ovs_active_flows);
      document.getElementById('cpThroughput').textContent = `${stats.control_plane.estimated_throughput_kbps} kbps`;
    }

    // KPI strip
    document.getElementById('kpiQuarantines').textContent = String(ctx.active_quarantines ?? 0);
    document.getElementById('kpiQuarantinesSub').textContent = `${ctx.active_rate_limits ?? 0} rate-limited hosts`;
    document.getElementById('kpiTotalFlows').textContent = String(ctx.total_flows ?? 0);
    document.getElementById('kpiTotalFlowsSub').textContent = isCloud ? 'Supabase PostgreSQL' : 'Local SQLite fallback';
    document.getElementById('kpiLatency').textContent = `${stats.avg_latency_ms ?? '--'} ms`;
    document.getElementById('kpiLatencySub').textContent = d.active_model || 'Ensemble Voting';

    renderTopologySchematic();
    renderHostDrawer();
    renderRecentEventsPreview(flows);
    renderTelemetryChart(flows);
    renderFirewallTables(rules);
    renderXaiView();
  }

  function renderTopologySchematic() {
    const ruleMap = getRuleMap();
    const endpointIps = ['10.0.0.1', '10.0.0.4', '10.0.0.2', '10.10.10.3', '10.0.0.3', '10.10.10.2'];

    endpointIps.forEach((ip) => {
      const rule = ruleMap[ip];
      const link = document.getElementById(`topo-link-${ip}`);
      const box = document.getElementById(`topo-box-${ip}`);
      const badgeBg = document.getElementById(`topo-badgebg-${ip}`);
      const statusTxt = document.getElementById(`topo-status-${ip}`);
      const nodeEl = document.getElementById(`topo-node-${ip}`);

      if (nodeEl) {
        nodeEl.classList.toggle('selected', state.selectedHostIp === ip);
      }
      if (!link || !box || !badgeBg || !statusTxt) return;

      const policy = rule ? String(rule.policy).toUpperCase() : 'NONE';
      const isProt = isProtectedHost(ip);

      if (policy === 'QUARANTINE') {
        link.setAttribute('stroke', '#DC2626');
        link.setAttribute('stroke-dasharray', '5 4');
        box.setAttribute('stroke', '#DC2626');
        badgeBg.setAttribute('fill', 'var(--danger-bg)');
        badgeBg.setAttribute('stroke', 'var(--danger-border)');
        statusTxt.setAttribute('fill', 'var(--danger-text)');
        statusTxt.textContent = `DROPPED · p=${rule.priority || 100}`;
      } else if (policy === 'RATE_LIMIT') {
        link.setAttribute('stroke', '#B45309');
        link.setAttribute('stroke-dasharray', '6 3');
        box.setAttribute('stroke', '#B45309');
        badgeBg.setAttribute('fill', 'var(--warning-bg)');
        badgeBg.setAttribute('stroke', 'var(--warning-border)');
        statusTxt.setAttribute('fill', 'var(--warning-text)');
        statusTxt.textContent = `LIMIT · ${rule.rate_limit_kbps || 512}k`;
      } else if (policy === 'WHITELIST' || isProt) {
        link.setAttribute('stroke', '#059669');
        link.removeAttribute('stroke-dasharray');
        box.setAttribute('stroke', '#059669');
        badgeBg.setAttribute('fill', 'var(--healthy-bg)');
        badgeBg.setAttribute('stroke', 'var(--healthy-border)');
        statusTxt.setAttribute('fill', 'var(--healthy-text)');
        statusTxt.textContent = isProt ? 'LOCKED' : 'WHITELIST';
      } else {
        link.setAttribute('stroke', '#64748B');
        link.removeAttribute('stroke-dasharray');
        box.setAttribute('stroke', 'var(--border-strong)');
        badgeBg.setAttribute('fill', 'var(--bg-subtle)');
        badgeBg.setAttribute('stroke', 'var(--border-hairline)');
        statusTxt.setAttribute('fill', 'var(--text-secondary)');
        statusTxt.textContent = 'ONLINE';
      }
    });

    const ctrlNode = document.getElementById('topo-node-10.10.10.1');
    if (ctrlNode) ctrlNode.classList.toggle('selected', state.selectedHostIp === '10.10.10.1');
  }

  function renderHostDrawer() {
    const ip = state.selectedHostIp;
    const meta = TOPOLOGY_HOSTS[ip] || { name: 'Monitored Endpoint', role: 'SDN Endpoint', defaultProtected: false };
    const rule = getRuleMap()[ip] || null;
    const protectedFlag = isProtectedHost(ip);
    const recentFlows = (state.dashboard && state.dashboard.recent_flows) || [];
    const hostFlowCount = recentFlows.filter((f) => f.src_ip === ip || f.dst_ip === ip).length;

    document.getElementById('drawerHostName').textContent = meta.name;
    document.getElementById('drawerHostIp').textContent = ip;
    document.getElementById('drawerFlowCount').textContent = String(hostFlowCount);
    document.getElementById('drawerPriority').textContent = rule ? `p=${rule.priority}` : 'Default (p=0)';
    document.getElementById('drawerReason').textContent = rule ? rule.reason : meta.role;

    const policyPill = document.getElementById('drawerPolicyPill');
    const policy = rule ? rule.policy : 'ONLINE';
    if (policy === 'QUARANTINE') {
      policyPill.className = 'pill pill-danger';
      policyPill.textContent = 'QUARANTINE';
    } else if (policy === 'RATE_LIMIT') {
      policyPill.className = 'pill pill-warning';
      policyPill.textContent = `RATE_LIMIT (${rule.rate_limit_kbps || 512}k)`;
    } else if (policy === 'WHITELIST' || protectedFlag) {
      policyPill.className = 'pill pill-healthy';
      policyPill.textContent = protectedFlag ? 'SYSTEM LOCKED' : 'WHITELIST';
    } else {
      policyPill.className = 'pill pill-neutral';
      policyPill.textContent = 'ONLINE';
    }

    document.getElementById('drawerLockNotice').classList.toggle('hidden', !protectedFlag);
    document.getElementById('drawerQuarantineBtn').disabled = protectedFlag;
    document.getElementById('drawerRateLimitBtn').disabled = protectedFlag;
    document.getElementById('drawerWhitelistBtn').disabled = protectedFlag;
    document.getElementById('drawerUnblockBtn').disabled = protectedFlag || !rule;
  }

  function renderRecentEventsPreview(flows) {
    const tbody = document.getElementById('recentEventsBody');
    if (!tbody) return;
    const top = flows.slice(0, 8);
    if (!top.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No flow telemetry recorded yet. Run a test scenario above.</td></tr>';
      return;
    }

    tbody.innerHTML = top.map((f) => {
      const actionCls = f.action === 'quarantine'
        ? 'pill-danger'
        : (f.action === 'rate_limit' ? 'pill-warning' : 'pill-healthy');
      return `
        <tr class="clickable" data-inspect-id="${escapeHtml(f.id)}">
          <td class="mono">${escapeHtml(formatShortTime(f.timestamp))}</td>
          <td class="mono">${escapeHtml(f.src_ip)} -&gt; ${escapeHtml(f.dst_ip)}</td>
          <td>${escapeHtml(f.threat_class)}</td>
          <td class="mono">${escapeHtml(Number(f.pkt_rate || 0).toFixed(1))} p/s</td>
          <td><span class="pill ${actionCls}">${escapeHtml(String(f.action || 'allow').toUpperCase())}</span></td>
        </tr>
      `;
    }).join('');
  }

  // ---------------------------------------------------------------------------
  // Rendering: Live Chart (Chart.js + Offline SVG Fallback)
  // ---------------------------------------------------------------------------
  function chartPalette() {
    const dark = state.theme === 'dark';
    return {
      text: dark ? '#94A3B8' : '#64748B',
      grid: dark ? 'rgba(51, 65, 85, 0.35)' : 'rgba(203, 213, 225, 0.55)',
      primary: dark ? '#3B82F6' : '#1D4ED8',
      primaryFill: dark ? 'rgba(59, 130, 246, 0.14)' : 'rgba(29, 78, 216, 0.08)',
      secondary: dark ? '#F87171' : '#DC2626',
    };
  }

  function updateChartTheme(chart) {
    const pal = chartPalette();
    chart.data.datasets[0].borderColor = pal.primary;
    chart.data.datasets[0].backgroundColor = pal.primaryFill;
    chart.data.datasets[1].borderColor = pal.secondary;
    chart.options.plugins.legend.labels.color = pal.text;
    chart.options.scales.x.ticks.color = pal.text;
    chart.options.scales.x.grid.color = pal.grid;
    chart.options.scales.y.ticks.color = pal.text;
    chart.options.scales.y.grid.color = pal.grid;
  }

  function renderTelemetryChart(flows) {
    const canvas = document.getElementById('liveTelemetryChart');
    const fallback = document.getElementById('liveChartFallback');
    if (!canvas || !fallback) return;

    const chronological = flows.slice(0, 20).reverse();

    if (typeof window.Chart === 'undefined') {
      canvas.classList.add('hidden');
      fallback.classList.remove('hidden');
      if (!chronological.length) {
        fallback.innerHTML = '<div class="empty-state">No flow samples yet. Run a scenario above to plot telemetry.</div>';
        return;
      }
      const maxRate = Math.max(1, ...chronological.map((f) => Number(f.pkt_rate || 0)));
      fallback.innerHTML = chronological.slice(-8).map((f) => {
        const pct = Math.min(100, Math.round((Number(f.pkt_rate || 0) / maxRate) * 100));
        return `
          <div style="display:flex;align-items:center;gap:8px;font-size:11px;">
            <span class="mono" style="width:64px;">${escapeHtml(formatShortTime(f.timestamp))}</span>
            <div class="xai-bar-track" style="flex:1;"><div class="xai-bar-fill" style="width:${pct}%"></div></div>
            <span class="mono" style="width:74px;text-align:right;">${escapeHtml(Number(f.pkt_rate || 0).toFixed(1))} p/s</span>
          </div>
        `;
      }).join('');
      return;
    }

    canvas.classList.remove('hidden');
    fallback.classList.add('hidden');
    const pal = chartPalette();

    if (!telemetryChart) {
      telemetryChart = new window.Chart(canvas.getContext('2d'), {
        type: 'line',
        data: {
          labels: [],
          datasets: [
            {
              label: 'Packet Rate (pkts/s)',
              data: [],
              borderColor: pal.primary,
              backgroundColor: pal.primaryFill,
              borderWidth: 2,
              pointRadius: 2.5,
              tension: 0.25,
              fill: true,
            },
            {
              label: 'Unique Dst Ports',
              data: [],
              borderColor: pal.secondary,
              backgroundColor: 'transparent',
              borderWidth: 1.75,
              pointRadius: 2.5,
              tension: 0.25,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          plugins: {
            legend: { labels: { color: pal.text, font: { size: 11, family: 'Inter, sans-serif' } } },
          },
          scales: {
            x: { ticks: { color: pal.text, font: { size: 10, family: 'JetBrains Mono, monospace' } }, grid: { color: pal.grid } },
            y: { ticks: { color: pal.text, font: { size: 10, family: 'JetBrains Mono, monospace' } }, grid: { color: pal.grid } },
          },
        },
      });
    }

    telemetryChart.data.labels = chronological.map((f) => formatShortTime(f.timestamp));
    telemetryChart.data.datasets[0].data = chronological.map((f) => Number(f.pkt_rate || 0));
    telemetryChart.data.datasets[1].data = chronological.map((f) => Number(f.unique_dst_ports || 0));
    telemetryChart.update('none');
  }

  // ---------------------------------------------------------------------------
  // Rendering: Traffic History (Paginated + Inline Host & Row Actions)
  // ---------------------------------------------------------------------------
  function policyBadgeHtml(policy) {
    const p = String(policy || 'NONE').toUpperCase();
    if (p === 'QUARANTINE') return '<span class="pill pill-danger">QUARANTINE</span>';
    if (p === 'RATE_LIMIT') return '<span class="pill pill-warning">RATE_LIMIT</span>';
    if (p === 'WHITELIST') return '<span class="pill pill-healthy">WHITELIST</span>';
    return '<span class="pill pill-neutral">NONE</span>';
  }

  function renderHistoryTable(storageMode) {
    const tbody = document.getElementById('historyTableBody');
    const summary = document.getElementById('historyPaginationSummary');
    const storageNote = document.getElementById('historyStorageNote');
    const prevBtn = document.getElementById('historyPrevBtn');
    const nextBtn = document.getElementById('historyNextBtn');
    const h = state.history;

    if (storageNote && storageMode) {
      storageNote.textContent = `Storage: ${storageMode === 'supabase_cloud' ? 'Supabase PostgreSQL' : 'Local SQLite'}`;
    }

    if (!h.flows.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No flow records match the current filter.</td></tr>';
      summary.textContent = `Showing 0 of ${h.total} entries`;
      prevBtn.disabled = h.offset <= 0;
      nextBtn.disabled = true;
      return;
    }

    tbody.innerHTML = h.flows.map((f) => {
      const actionLower = String(f.action || 'allow').toLowerCase();
      const actionBadge = actionLower === 'quarantine'
        ? '<span class="pill pill-danger">QUARANTINE</span>'
        : (actionLower === 'rate_limit'
          ? '<span class="pill pill-warning">RATE_LIMIT</span>'
          : '<span class="pill pill-healthy">ALLOW</span>');

      const confPct = `${(Number(f.confidence || 0) * 100).toFixed(1)}%`;
      const isProt = (f.live_rule && f.live_rule.is_protected) || isProtectedHost(f.src_ip);
      const hasRule = f.live_rule_status && f.live_rule_status !== 'NONE';

      const ruleControls = isProt
        ? '<span class="pill pill-healthy" title="Protected infrastructure host">Protected</span>'
        : `
          <button type="button" class="btn btn-sm btn-danger-outline" data-rule-ip="${escapeHtml(f.src_ip)}" data-rule-policy="QUARANTINE" title="Quarantine source IP">Quarantine</button>
          <button type="button" class="btn btn-sm btn-warning-outline" data-rule-ip="${escapeHtml(f.src_ip)}" data-rule-policy="RATE_LIMIT" title="Rate-limit source IP to 512 kbps">Limit</button>
          ${hasRule ? `<button type="button" class="btn btn-sm" data-unblock-ip="${escapeHtml(f.src_ip)}" title="Remove active host rule">Unblock</button>` : ''}
        `;

      return `
        <tr>
          <td class="mono">${escapeHtml(formatTimestamp(f.timestamp))}</td>
          <td>
            <div class="mono" style="font-weight: 600; color: var(--text-primary);">${escapeHtml(f.src_ip)} -&gt; ${escapeHtml(f.dst_ip)}</div>
            <div class="mono" style="font-size: 11px; color: var(--text-muted);">${escapeHtml(f.pkt_rate)} p/s · ${escapeHtml(f.unique_dst_ports)} ports · SYN ${(Number(f.syn_ratio || 0) * 100).toFixed(0)}%</div>
          </td>
          <td>
            <div style="font-weight: 600; color: var(--text-primary);">${escapeHtml(f.threat_class)}</div>
            <div style="font-size: 11px; color: var(--text-muted);">${escapeHtml(f.protocol)} · ${escapeHtml(f.scenario_label)}</div>
          </td>
          <td class="mono">${escapeHtml(confPct)}</td>
          <td>${actionBadge}</td>
          <td>${policyBadgeHtml(f.live_rule_status)}</td>
          <td>
            <div class="row-actions">
              <button type="button" class="btn btn-sm" data-inspect-history-id="${escapeHtml(f.id)}">Inspect XAI</button>
              ${ruleControls}
              <button type="button" class="btn btn-sm btn-danger-outline" data-delete-flow-id="${escapeHtml(f.id)}" title="Delete flow record" aria-label="Delete flow ${escapeHtml(f.id)}">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>
              </button>
            </div>
          </td>
        </tr>
      `;
    }).join('');

    const start = h.offset + 1;
    const end = Math.min(h.offset + h.flows.length, h.total);
    summary.textContent = `Showing ${start}-${end} of ${h.total} entries`;
    prevBtn.disabled = h.offset <= 0;
    nextBtn.disabled = h.offset + h.limit >= h.total;
  }

  // ---------------------------------------------------------------------------
  // Rendering: Access Rules (Custom Rules vs Protected Infrastructure)
  // ---------------------------------------------------------------------------
  function renderFirewallTables(rules) {
    const customBody = document.getElementById('customRulesBody');
    const protBody = document.getElementById('protectedRulesBody');
    const countPill = document.getElementById('customRulesCountPill');
    if (!customBody || !protBody) return;

    const customRules = rules.filter((r) => !r.is_protected);
    const protectedRules = rules.filter((r) => r.is_protected);

    if (countPill) countPill.textContent = `${customRules.length} active`;

    if (!customRules.length) {
      customBody.innerHTML = '<tr><td colspan="10" class="empty-state">No custom firewall overrides active. Threats contained automatically or rules installed above appear here.</td></tr>';
    } else {
      customBody.innerHTML = customRules.map((r) => `
        <tr>
          <td class="mono">#${escapeHtml(r.id)}</td>
          <td class="mono" style="font-weight: 600; color: var(--text-primary);">${escapeHtml(r.target_ip)}</td>
          <td>${policyBadgeHtml(r.policy)}</td>
          <td class="mono">${r.rate_limit_kbps ? `${escapeHtml(r.rate_limit_kbps)} kbps` : 'N/A'}</td>
          <td class="mono">${escapeHtml(r.protocol_match || 'Any IPv4')}</td>
          <td class="mono">${escapeHtml(r.priority)}</td>
          <td>${escapeHtml(r.reason)}</td>
          <td class="mono">${escapeHtml(r.installed_by)}</td>
          <td class="mono">${escapeHtml(formatTimestamp(r.created_at))}</td>
          <td>
            <button type="button" class="btn btn-sm" data-unblock-ip="${escapeHtml(r.target_ip)}">Remove / Unblock</button>
          </td>
        </tr>
      `).join('');
    }

    if (!protectedRules.length) {
      protBody.innerHTML = '<tr><td colspan="7" class="empty-state">No protected infrastructure rows found.</td></tr>';
    } else {
      protBody.innerHTML = protectedRules.map((r) => `
        <tr>
          <td class="mono">#${escapeHtml(r.id)}</td>
          <td class="mono" style="font-weight: 600; color: var(--text-primary);">${escapeHtml(r.target_ip)}</td>
          <td>${policyBadgeHtml(r.policy)}</td>
          <td class="mono">${escapeHtml(r.protocol_match || 'Any IPv4')}</td>
          <td class="mono">${escapeHtml(r.priority)}</td>
          <td>${escapeHtml(r.reason)}</td>
          <td><span class="pill pill-healthy">System Locked</span></td>
        </tr>
      `).join('');
    }
  }

  // ---------------------------------------------------------------------------
  // Rendering: AI Detection & XAI
  // ---------------------------------------------------------------------------
  function renderXaiView() {
    const picker = document.getElementById('xaiFlowPicker');
    const recent = (state.dashboard && state.dashboard.recent_flows) || [];
    const combined = [...recent];
    if (state.selectedFlow && !combined.some((f) => f.id === state.selectedFlow.id)) {
      combined.unshift(state.selectedFlow);
    }

    if (picker) {
      if (!combined.length) {
        picker.innerHTML = '<option value="">No flows recorded yet</option>';
      } else {
        picker.innerHTML = combined.map((f) => {
          const selectedAttr = state.selectedFlow && f.id === state.selectedFlow.id ? 'selected' : '';
          return `<option value="${escapeHtml(f.id)}" ${selectedAttr}>#${escapeHtml(f.id)} · ${escapeHtml(f.src_ip)} -> ${escapeHtml(f.dst_ip)} (${escapeHtml(f.threat_class)})</option>`;
        }).join('');
      }
    }

    const flow = state.selectedFlow;
    const metaEl = document.getElementById('xaiFlowMeta');
    const barsEl = document.getElementById('xaiFeatureBars');
    const pillEl = document.getElementById('xaiDecisionPill');
    const driftEl = document.getElementById('xaiDriftValue');
    const expEl = document.getElementById('xaiExplanationText');
    const votesEl = document.getElementById('xaiVotesGrid');

    if (!flow) {
      metaEl.textContent = 'Select a flow from Overview or Traffic History to inspect mathematical feature attributions.';
      return;
    }

    const confPct = `${(Number(flow.confidence || 0) * 100).toFixed(1)}%`;
    metaEl.textContent = `Flow #${flow.id} · ${flow.src_ip} -> ${flow.dst_ip} · ${flow.protocol || 'TCP'} · ${flow.threat_class} (${confPct} confidence) · ${formatTimestamp(flow.timestamp)}`;

    const action = String(flow.action || 'allow').toLowerCase();
    pillEl.className = action === 'quarantine'
      ? 'pill pill-danger'
      : (action === 'rate_limit' ? 'pill pill-warning' : 'pill pill-healthy');
    pillEl.textContent = action.toUpperCase();

    const driftVal = Number(flow.drift_index ?? 0).toFixed(3);
    driftEl.textContent = driftVal;
    expEl.textContent = flow.explanation || 'No narrative explanation stored for this window.';

    const xai = flow.xai_contributions || {};
    const sortedFeats = Object.entries(xai).sort((a, b) => Number(b[1]) - Number(a[1]));
    if (!sortedFeats.length) {
      barsEl.innerHTML = '<div class="empty-state">No per-feature XAI attribution weights attached to this record.</div>';
    } else {
      barsEl.innerHTML = sortedFeats.map(([feat, pct]) => {
        const numPct = Math.max(0, Math.min(100, Number(pct || 0)));
        const desc = FEATURE_DESCRIPTIONS[feat] || 'Telemetry window feature contribution.';
        return `
          <div class="xai-feature-item" title="${escapeHtml(desc)}">
            <div class="xai-feature-top">
              <span class="mono" style="font-weight: 600; color: var(--text-primary);">${escapeHtml(feat)}</span>
              <span class="mono" style="font-weight: 700; color: var(--accent);">${numPct.toFixed(2)}%</span>
            </div>
            <div class="xai-bar-track">
              <div class="xai-bar-fill" style="width: ${numPct}%"></div>
            </div>
            <div class="xai-feature-desc">${escapeHtml(desc)}</div>
          </div>
        `;
      }).join('');
    }

    const votes = flow.model_votes || {};
    const voteEntries = Object.entries(votes);
    if (!voteEntries.length) {
      votesEl.innerHTML = '<div class="empty-state">No model consensus votes recorded.</div>';
    } else {
      votesEl.innerHTML = voteEntries.map(([modelName, voteVal]) => {
        const flagged = Number(voteVal) === 1;
        return `
          <div class="vote-card">
            <div class="vote-model">${escapeHtml(modelName)}</div>
            <div>
              <span class="pill ${flagged ? 'pill-danger' : 'pill-healthy'}">
                ${flagged ? 'Anomaly (1)' : 'Normal (0)'}
              </span>
            </div>
          </div>
        `;
      }).join('');
    }
  }

  function renderModelsBenchmark() {
    const tbody = document.getElementById('modelsBenchmarkBody');
    if (!tbody || !state.modelsData) return;
    const benchmarks = state.modelsData.benchmarks || [];
    if (!benchmarks.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No evaluation benchmarks available.</td></tr>';
      return;
    }
    tbody.innerHTML = benchmarks.map((b) => `
      <tr>
        <td style="font-weight: 600; color: var(--text-primary);">${escapeHtml(b.model)}</td>
        <td class="mono">${Number(b.precision).toFixed(4)}</td>
        <td class="mono">${Number(b.recall).toFixed(4)}</td>
        <td class="mono" style="font-weight: 700; color: var(--accent);">${Number(b.f1_score).toFixed(4)}</td>
        <td class="mono">${Number(b.false_positive_rate).toFixed(4)}</td>
        <td class="mono">${Number(b.latency_ms_per_sample).toFixed(4)} ms</td>
      </tr>
    `).join('');
  }

  // ---------------------------------------------------------------------------
  // Rendering: Audit Log & Robustness Benchmarks
  // ---------------------------------------------------------------------------
  function renderAuditTable() {
    const tbody = document.getElementById('auditTableBody');
    if (!tbody) return;
    if (!state.audits.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No audit trail entries recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = state.audits.map((a) => `
      <tr>
        <td class="mono">${escapeHtml(formatTimestamp(a.timestamp))}</td>
        <td class="mono" style="font-weight: 600; color: var(--text-primary);">${escapeHtml(a.actor || a.username)}</td>
        <td><span class="pill ${a.role === 'admin' ? 'pill-accent' : 'pill-neutral'}">${escapeHtml(String(a.role || '').toUpperCase())}</span></td>
        <td class="mono" style="font-weight: 600;">${escapeHtml(a.action)}</td>
        <td class="mono">${escapeHtml(a.target || 'system')}</td>
        <td>${escapeHtml(a.details)}</td>
      </tr>
    `).join('');
  }

  function renderRobustness() {
    const rob = state.robustness;
    if (!rob) return;

    document.getElementById('kpiRobustness').textContent = `${rob.pass_rate_pct}%`;
    document.getElementById('kpiThroughputSub').textContent = `${Number(rob.max_throughput_flows_per_sec || 0).toLocaleString()} flows/s capacity`;

    const summaryEl = document.getElementById('robustnessSummary');
    if (summaryEl) {
      summaryEl.textContent = `Pass rate: ${rob.passed_scenarios}/${rob.total_scenarios} (${rob.pass_rate_pct}%) · 1,000-flow batch latency: ${rob.batch_1000_latency_ms} ms (${Number(rob.max_throughput_flows_per_sec || 0).toLocaleString()} flows/s).`;
    }

    const tbody = document.getElementById('robustnessTableBody');
    if (!tbody) return;
    const scenarios = rob.scenarios || [];
    tbody.innerHTML = scenarios.map((s) => `
      <tr>
        <td style="font-weight: 600; color: var(--text-primary);">${escapeHtml(s.name)}</td>
        <td>${escapeHtml(s.category)}</td>
        <td class="mono">${escapeHtml(String(s.expected).toUpperCase())}</td>
        <td class="mono">${escapeHtml(String(s.actual).toUpperCase())}</td>
        <td class="mono">${escapeHtml(s.latency_ms)} ms</td>
        <td><span class="pill ${s.passed ? 'pill-healthy' : 'pill-danger'}">${s.passed ? 'PASS' : 'FAIL'}</span></td>
      </tr>
    `).join('');
  }

  // ---------------------------------------------------------------------------
  // Action Dispatchers
  // ---------------------------------------------------------------------------
  async function runScenario(scenario) {
    try {
      const res = await apiFetch('/api/simulate', {
        method: 'POST',
        body: JSON.stringify({ scenario }),
      });
      await refreshAll(true);
      const flows = (state.dashboard && state.dashboard.recent_flows) || [];
      const created = flows.find((f) => f.id === res.id) || flows[0] || null;
      if (created) {
        state.selectedFlow = created;
        state.pinnedFlowId = created.id;
        renderXaiView();
      }
      const actionLabel = String(res.action || 'allow').toUpperCase();
      showToast(
        `Simulated: ${res.threat_type}`,
        `${res.src_ip} classified as ${res.threat_type} -> ${actionLabel} (${res.inference_latency_ms} ms)`,
        res.action === 'quarantine' ? 'warning' : 'success'
      );
    } catch (_) {
      // Handled by apiFetch
    }
  }

  async function replaySamplePcaps() {
    try {
      const res = await apiFetch('/api/pcap/analyze_samples', { method: 'POST' });
      await refreshAll(true);
      const flows = (state.dashboard && state.dashboard.recent_flows) || [];
      if (flows.length) {
        state.selectedFlow = flows[0];
        state.pinnedFlowId = flows[0].id;
        renderXaiView();
      }
      showToast(
        'Sample PCAP Replay Complete',
        `Processed ${res.files_processed} .pcap files (${res.flows_evaluated} flow windows evaluated).`,
        'success'
      );
    } catch (_) {}
  }

  async function uploadCustomPcap(file) {
    if (!file) return;
    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      let binary = '';
      for (let i = 0; i < bytes.byteLength; i += 1) {
        binary += String.fromCharCode(bytes[i]);
      }
      const pcap_base64 = btoa(binary);
      const res = await apiFetch('/api/pcap/upload', {
        method: 'POST',
        body: JSON.stringify({ filename: file.name, pcap_base64 }),
      });
      await refreshAll(true);
      showToast(
        'PCAP Upload Evaluated',
        `${file.name}: extracted and classified ${res.flows_extracted} flow window(s).`,
        'success'
      );
    } catch (_) {}
  }

  async function applyFirewallRule({ target_ip, policy, rate_limit_kbps, protocol_match, reason }) {
    try {
      const payload = {
        target_ip: target_ip.trim(),
        policy,
        protocol_match: protocol_match || 'Any IPv4',
        reason: reason || 'Manual SOC Policy',
      };
      if (policy === 'RATE_LIMIT') {
        payload.rate_limit_kbps = Number(rate_limit_kbps || 512);
      }
      const res = await apiFetch('/api/firewall/rule', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      await refreshAll(true);
      showToast(
        'Firewall Policy Applied',
        `${res.rule.policy} rule installed for ${res.rule.target_ip}.`,
        'success'
      );
    } catch (_) {}
  }

  async function removeFirewallRule(targetIp) {
    try {
      const res = await apiFetch(`/api/firewall/rule/${encodeURIComponent(targetIp.trim())}`, {
        method: 'DELETE',
      });
      await refreshAll(true);
      showToast(
        'Host Rule Removed',
        `Unblocked ${res.target_ip} (${res.removed_count} rule(s) removed).`,
        'success'
      );
    } catch (_) {}
  }

  async function deleteSingleFlow(flowId) {
    try {
      await apiFetch(`/api/history/flows/${encodeURIComponent(flowId)}`, { method: 'DELETE' });
      if (state.pinnedFlowId === Number(flowId)) {
        state.pinnedFlowId = null;
        state.selectedFlow = null;
      }
      await refreshAll(true);
      showToast('Flow Deleted', `Removed flow telemetry record #${flowId}.`, 'success');
    } catch (_) {}
  }

  async function clearAllFlows() {
    try {
      const res = await apiFetch('/api/history/flows', { method: 'DELETE' });
      state.pinnedFlowId = null;
      state.selectedFlow = null;
      state.history.offset = 0;
      await refreshAll(true);
      showToast('Traffic History Cleared', `Deleted ${res.deleted_count} persistent flow record(s).`, 'success');
    } catch (_) {}
  }

  async function clearAuditLogs() {
    try {
      await apiFetch('/api/history/audit', { method: 'DELETE' });
      await refreshAll(true);
      showToast('Audit Log Cleared', 'Previous audit records cleared and reset event logged.', 'success');
    } catch (_) {}
  }

  function exportHistoryCsv() {
    const rows = state.history.flows.length
      ? state.history.flows
      : ((state.dashboard && state.dashboard.recent_flows) || []);
    if (!rows.length) {
      showToast('Nothing to Export', 'No flow records are currently loaded.', 'warning');
      return;
    }
    const headers = [
      'id', 'timestamp', 'src_ip', 'dst_ip', 'protocol', 'scenario_label',
      'threat_class', 'action', 'confidence', 'model_used', 'pkt_rate',
      'byte_rate', 'mean_pkt_size', 'unique_dst_ports', 'syn_ratio', 'live_rule_status',
    ];
    const csvLines = [headers.join(',')];
    rows.forEach((r) => {
      csvLines.push(headers.map((k) => JSON.stringify(r[k] ?? '')).join(','));
    });
    const blob = new Blob([csvLines.join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'nest_traffic_history.csv';
    a.click();
    URL.revokeObjectURL(url);
  }

  async function downloadExecutiveReport() {
    try {
      const res = await fetch('/api/reports/executive');
      const md = await res.text();
      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'NEST_Executive_Security_Report.md';
      a.click();
      URL.revokeObjectURL(url);
    } catch (_) {
      showToast('Report Download Failed', 'Unable to fetch executive markdown report.', 'error');
    }
  }

  function inspectFlowById(flowId) {
    const idNum = Number(flowId);
    const pool = [
      ...state.history.flows,
      ...((state.dashboard && state.dashboard.recent_flows) || []),
    ];
    const found = pool.find((f) => Number(f.id) === idNum);
    if (found) {
      state.selectedFlow = found;
      state.pinnedFlowId = found.id;
      switchView('xai');
    }
  }

  // ---------------------------------------------------------------------------
  // Event Wiring
  // ---------------------------------------------------------------------------
  function bindEvents() {
    // Sidebar navigation & collapse
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    document.getElementById('collapseSidebarBtn').addEventListener('click', () => {
      document.getElementById('appSidebar').classList.toggle('collapsed');
    });
    document.getElementById('mobileMenuBtn').addEventListener('click', () => {
      window.toggleMobileSidebar();
    });

    // Header actions
    document.getElementById('themeToggleBtn').addEventListener('click', () => {
      applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    });
    document.getElementById('roleAuthBtn').addEventListener('click', openAuthModal);
    document.getElementById('howItWorksBtn').addEventListener('click', () => {
      localStorage.removeItem('nest_orientation_dismissed');
      applyOrientationState();
      switchView('overview');
    });
    document.getElementById('dismissOrientationBtn').addEventListener('click', () => {
      localStorage.setItem('nest_orientation_dismissed', '1');
      applyOrientationState();
    });
    document.getElementById('modelSelect').addEventListener('change', async (ev) => {
      try {
        await apiFetch('/api/models/select', {
          method: 'POST',
          body: JSON.stringify({ model_name: ev.target.value }),
        });
        await refreshAll(false);
        showToast('Detection Model Updated', `Active AI engine set to ${ev.target.value}.`, 'success');
      } catch (_) {
        if (state.dashboard && state.dashboard.active_model) {
          ev.target.value = state.dashboard.active_model;
        }
      }
    });

    // Topology SVG host nodes
    document.querySelectorAll('.topo-node').forEach((node) => {
      node.addEventListener('click', () => {
        state.selectedHostIp = node.dataset.ip;
        renderTopologySchematic();
        renderHostDrawer();
      });
    });

    // Host Drawer action buttons
    document.getElementById('drawerQuarantineBtn').addEventListener('click', () => {
      applyFirewallRule({
        target_ip: state.selectedHostIp,
        policy: 'QUARANTINE',
        reason: 'Manual Quarantine via Topology Drawer',
      });
    });
    document.getElementById('drawerRateLimitBtn').addEventListener('click', () => {
      applyFirewallRule({
        target_ip: state.selectedHostIp,
        policy: 'RATE_LIMIT',
        rate_limit_kbps: 512,
        reason: 'Manual 512 kbps Policing via Topology Drawer',
      });
    });
    document.getElementById('drawerWhitelistBtn').addEventListener('click', () => {
      applyFirewallRule({
        target_ip: state.selectedHostIp,
        policy: 'WHITELIST',
        reason: 'Manual Trust Whitelist via Topology Drawer',
      });
    });
    document.getElementById('drawerUnblockBtn').addEventListener('click', () => {
      removeFirewallRule(state.selectedHostIp);
    });

    // Traffic Test Bench
    document.querySelectorAll('.sim-btn').forEach((btn) => {
      btn.addEventListener('click', () => runScenario(btn.dataset.scenario));
    });
    document.getElementById('replayPcapBtn').addEventListener('click', replaySamplePcaps);
    document.getElementById('pcapFileInput').addEventListener('change', (ev) => {
      const file = ev.target.files[0];
      if (file) uploadCustomPcap(file);
      ev.target.value = '';
    });

    // Recent Events preview click & View Full History
    document.getElementById('viewFullHistoryBtn').addEventListener('click', () => switchView('history'));
    document.getElementById('recentEventsBody').addEventListener('click', (ev) => {
      const row = ev.target.closest('tr[data-inspect-id]');
      if (row) inspectFlowById(row.dataset.inspectId);
    });

    // Traffic History toolbar & table delegation
    document.getElementById('historySearchInput').addEventListener('input', (ev) => {
      clearTimeout(searchDebounceTimer);
      searchDebounceTimer = setTimeout(() => {
        state.history.search = ev.target.value.trim();
        state.history.offset = 0;
        fetchHistoryFlows().catch(() => {});
      }, 220);
    });
    document.getElementById('historyFilterPills').addEventListener('click', (ev) => {
      const pill = ev.target.closest('.filter-pill');
      if (!pill) return;
      document.querySelectorAll('#historyFilterPills .filter-pill').forEach((p) => p.classList.remove('active'));
      pill.classList.add('active');
      state.history.action = pill.dataset.action || '';
      state.history.offset = 0;
      fetchHistoryFlows().catch(() => {});
    });
    document.getElementById('historyPageSize').addEventListener('change', (ev) => {
      state.history.limit = Number(ev.target.value || 25);
      state.history.offset = 0;
      fetchHistoryFlows().catch(() => {});
    });
    document.getElementById('historyPrevBtn').addEventListener('click', () => {
      state.history.offset = Math.max(0, state.history.offset - state.history.limit);
      fetchHistoryFlows().catch(() => {});
    });
    document.getElementById('historyNextBtn').addEventListener('click', () => {
      if (state.history.offset + state.history.limit < state.history.total) {
        state.history.offset += state.history.limit;
        fetchHistoryFlows().catch(() => {});
      }
    });
    document.getElementById('exportCsvBtn').addEventListener('click', exportHistoryCsv);
    document.getElementById('downloadReportBtn').addEventListener('click', downloadExecutiveReport);
    document.getElementById('clearHistoryBtn').addEventListener('click', () => {
      openConfirmModal(
        'Clear All Traffic History',
        'Permanently delete every flow telemetry record from persistent storage? Active firewall rules will remain intact.',
        clearAllFlows
      );
    });

    document.getElementById('historyTableBody').addEventListener('click', (ev) => {
      const inspectBtn = ev.target.closest('[data-inspect-history-id]');
      if (inspectBtn) {
        inspectFlowById(inspectBtn.dataset.inspectHistoryId);
        return;
      }
      const ruleBtn = ev.target.closest('[data-rule-ip]');
      if (ruleBtn) {
        const policy = ruleBtn.dataset.rulePolicy;
        applyFirewallRule({
          target_ip: ruleBtn.dataset.ruleIp,
          policy,
          rate_limit_kbps: policy === 'RATE_LIMIT' ? 512 : undefined,
          reason: `Manual ${policy} from Traffic History`,
        });
        return;
      }
      const unblockBtn = ev.target.closest('[data-unblock-ip]');
      if (unblockBtn) {
        removeFirewallRule(unblockBtn.dataset.unblockIp);
        return;
      }
      const delBtn = ev.target.closest('[data-delete-flow-id]');
      if (delBtn) {
        deleteSingleFlow(delBtn.dataset.deleteFlowId);
      }
    });

    // Access Rules Form & Table Delegation
    const fwPolicySel = document.getElementById('fwPolicy');
    const fwRateInput = document.getElementById('fwRateKbps');
    fwPolicySel.addEventListener('change', () => {
      fwRateInput.disabled = fwPolicySel.value !== 'RATE_LIMIT';
    });
    document.getElementById('firewallRuleForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      applyFirewallRule({
        target_ip: document.getElementById('fwTargetIp').value,
        policy: fwPolicySel.value,
        rate_limit_kbps: fwRateInput.value,
        protocol_match: document.getElementById('fwProtocol').value,
        reason: document.getElementById('fwReason').value,
      });
    });
    document.getElementById('customRulesBody').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-unblock-ip]');
      if (btn) removeFirewallRule(btn.dataset.unblockIp);
    });

    // XAI flow picker
    document.getElementById('xaiFlowPicker').addEventListener('change', (ev) => {
      if (ev.target.value) inspectFlowById(ev.target.value);
    });

    // Audit & Benchmarks
    document.getElementById('clearAuditBtn').addEventListener('click', () => {
      openConfirmModal(
        'Clear Operator Audit Log',
        'Permanently clear existing audit trail entries? A new entry recording this clear event will be written.',
        clearAuditLogs
      );
    });
    document.getElementById('runRobustnessBtn').addEventListener('click', async () => {
      try {
        state.robustness = await apiFetch('/api/robustness/run', { method: 'POST' });
        renderRobustness();
        await fetchAuditHistory();
        showToast('Verification Complete', `Robustness suite finished at ${state.robustness.pass_rate_pct}% pass rate.`, 'success');
      } catch (_) {}
    });

    // Auth modal controls
    document.getElementById('closeAuthModalBtn').addEventListener('click', closeAuthModal);
    document.getElementById('signOutBtn').addEventListener('click', () => clearAuthSession(true));
    document.getElementById('fillAdminDemoBtn').addEventListener('click', () => {
      document.getElementById('authUsername').value = 'admin';
      document.getElementById('authPassword').value = 'Admin@SDN2026';
    });
    document.getElementById('fillAnalystDemoBtn').addEventListener('click', () => {
      document.getElementById('authUsername').value = 'analyst';
      document.getElementById('authPassword').value = 'Analyst@SDN2026';
    });
    document.getElementById('loginSubmitBtn').addEventListener('click', () => submitAuth('login'));
    document.getElementById('registerSubmitBtn').addEventListener('click', () => submitAuth('register'));

    // Confirm modal controls
    document.getElementById('confirmCancelBtn').addEventListener('click', closeConfirmModal);
    document.getElementById('confirmCancelTopBtn').addEventListener('click', closeConfirmModal);
    document.getElementById('confirmProceedBtn').addEventListener('click', async () => {
      const cb = state.confirmCallback;
      closeConfirmModal();
      if (typeof cb === 'function') await cb();
    });
  }

  // ---------------------------------------------------------------------------
  // Boot
  // ---------------------------------------------------------------------------
  document.addEventListener('DOMContentLoaded', async () => {
    applyTheme(state.theme);
    applyOrientationState();
    bindEvents();
    await verifyStoredSession();
    await refreshAll(true);

    setInterval(() => {
      updateSyncAgeLabel();
    }, 1000);

    setInterval(() => {
      const toggle = document.getElementById('autoRefreshToggle');
      if (toggle && toggle.checked) {
        refreshAll(false);
      }
    }, 2500);
  });
})();
