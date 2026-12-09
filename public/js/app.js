/**
 * Vertex Sentry — app.js
 * Application bootstrapper, workspace router, dynamic DHCP overlay, and SSE event stream.
 */

const ALL_SECTION_IDS = [
  'overviewHeadlineCard',
  'overviewKpiStrip',
  'downedDevicesTriageCard',
  'topologySection',
  'notificationsCard',
  'routerSection',
  'lanAssetsSection',
  'ispSection',
  'pingGraphSection',
  'nmapSection',
  'toolkitSection',
  'eventsSection',
  'gamingSection',
  'facebookSection'
];

const OVERVIEW_SECTION_IDS = [
  'overviewHeadlineCard',
  'overviewKpiStrip',
  'pingGraphSection'
];

const WORKSPACE_SECTIONS_MAP = {
  overview: OVERVIEW_SECTION_IDS,
  triage: ['downedDevicesTriageCard'],
  topology: ['topologySection'],
  devices: ['lanAssetsSection'],
  internet: ['ispSection', 'routerSection'],
  alerts: ['notificationsCard'],
  ping: ['pingGraphSection'],
  nmap: ['nmapSection'],
  toolkit: ['toolkitSection'],
  events: ['eventsSection'],
  gaming: ['gamingSection'],
  facebook: ['facebookSection']
};

const WORKSPACE_META_MAP = {
  overview: {
    tag: 'Overview',
    sub: 'Network health, device inventory, and internet response times'
  },
  triage: {
    tag: 'Device Health',
    sub: 'Connectivity checks for routers, access points, and switches'
  },
  topology: {
    tag: 'Network Map',
    sub: 'Network links and device health'
  },
  devices: {
    tag: 'Devices',
    sub: 'Monitored and discovered devices'
  },
  internet: {
    tag: 'Internet & Routers',
    sub: 'WAN traffic, ISP tests, and router port status'
  },
  alerts: {
    tag: 'Alerts',
    sub: 'Active incidents and alert history'
  },
  ping: {
    tag: 'Ping & Uptime',
    sub: 'Response times and reachability history'
  },
  nmap: {
    tag: 'Port Checks',
    sub: 'Review exposed services on managed devices'
  },
  toolkit: {
    tag: 'Connection Tools',
    sub: 'Traceroute, DNS lookup, and TCP checks'
  },
  events: {
    tag: 'History & Logs',
    sub: 'Searchable audit history, outages, device changes, and live console'
  },
  gaming: {
    tag: 'Game Detector',
    sub: 'Detected game activity and device restrictions'
  },
  facebook: {
    tag: 'Facebook Detector',
    sub: 'Real-time Facebook App & Website activity (Messenger excluded)'
  }
};

const DEVICE_FILTERS = new Set(['all', 'connected', 'favorites', 'new', 'ignored', 'down', 'offline', 'disconnected', 'archived', 'monitored']);
let currentWorkspace = 'overview';
let dashboardSnapshotRequest = null;
let lastDashboardUpdate = 0;
let lastDashboardSample = 0;
let snapshotFailed = false;
let deviceLookupRows = [];
let realtimeSocket = null;
let realtimeTransport = 'connecting';
let realtimePingTimer = null;
let wsReconnectDelayMs = 500;
let wsEverConnected = false;

function syncMobileSidebar() {
  const sidebar = document.getElementById('appSidebar');
  const button = document.getElementById('btnMobileMenu');
  const open = sidebar.classList.contains('open');
  sidebar.inert = window.matchMedia('(max-width: 960px)').matches && !open;
  button.setAttribute('aria-expanded', String(open));
  button.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
}

function toggleMobileSidebar() {
  const side = document.getElementById('appSidebar');
  const backdrop = document.getElementById('mobileNavBackdrop');
  if (!side) return;
  const opening = !side.classList.contains('open');
  side.classList.toggle('open', opening);
  if (backdrop) backdrop.classList.toggle('open', opening);
  syncMobileSidebar();
  if (opening) side.querySelector('[aria-current="page"]')?.focus();
}

function closeMobileSidebar(restoreFocus = false) {
  const side = document.getElementById('appSidebar');
  const backdrop = document.getElementById('mobileNavBackdrop');
  const wasOpen = side?.classList.contains('open');
  if (side) side.classList.remove('open');
  if (backdrop) backdrop.classList.remove('open');
  syncMobileSidebar();
  if (wasOpen && restoreFocus) document.getElementById('btnMobileMenu').focus();
}

function navigateSidebar(target, event, updateUrl = true) {
  if (event && (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)) return;
  if (event) event.preventDefault();
  const mobileWasOpen = document.getElementById('appSidebar').classList.contains('open');
  closeMobileSidebar();
  if (target === 'router') target = 'internet';
  if (!Object.hasOwn(WORKSPACE_SECTIONS_MAP, target)) target = 'overview';
  currentWorkspace = target;
  if (updateUrl) setWorkspaceHash(target);
  if (typeof resetSlaHoverTooltips === 'function') resetSlaHoverTooltips();
  const visibleIds = WORKSPACE_SECTIONS_MAP[target] || OVERVIEW_SECTION_IDS;

  ALL_SECTION_IDS.forEach(id => {
    const el = document.getElementById(id);
    if (el) {
      el.style.display = visibleIds.includes(id) ? '' : 'none';
    }
  });

  document.querySelectorAll('#sidebarWorkspaceNav [data-nav]').forEach(link => {
    const active = link.getAttribute('data-nav') === target;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });

  const meta = WORKSPACE_META_MAP[target] || WORKSPACE_META_MAP.overview;
  const tagEl = document.getElementById('headerActiveBreadcrumb');
  const subEl = document.getElementById('headerActiveSub');
  if (tagEl) {
    tagEl.textContent = meta.tag;
    if (mobileWasOpen) tagEl.focus({preventScroll: true});
  }
  if (subEl) subEl.textContent = meta.sub;
  document.title = `${meta.tag} | Vertex Sentry`;

  window.scrollTo({ top: 0, behavior: 'auto' });

  if (
    (target === 'overview' || target === 'internet' || target === 'ping') &&
    appState.isp &&
    appState.isp.pingGraph
  ) {
    setTimeout(() => {
      drawPingChart(
        appState.isp.pingGraph.targets || [],
        appState.isp.pingGraph.timeseries || {}
      );
    }, 50);
  }
  if (target === 'internet' && typeof drawWanLiveChart === 'function') {
    setTimeout(drawWanLiveChart, 50);
  }
  if (target === 'nmap' && typeof loadNmapCatalog === 'function') {
    loadNmapCatalog();
  }
  if (target === 'events') {
    if (typeof loadHistoryLogs === 'function') loadHistoryLogs(false);
    if (typeof scrollTerminalToBottom === 'function') {
      setTimeout(() => scrollTerminalToBottom(false), 30);
    }
  }
  if (target === 'gaming' && typeof scrollGameTerminalToBottom === 'function') {
    setTimeout(() => scrollGameTerminalToBottom(true), 30);
  }
  if (target === 'facebook' && typeof scrollFacebookTerminalToBottom === 'function') {
    setTimeout(() => scrollFacebookTerminalToBottom(true), 30);
  }
}

function selectSidebarDeviceFilter(filter, event) {
  if (event && (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)) return;
  if (event) event.preventDefault();
  const search = document.getElementById('deviceSearchInput');
  if (search) search.value = '';
  currentDeviceSearch = '';
  selectDeviceFilter(filter, false, false);
  navigateSidebar('devices');
}

function setWorkspaceHash(target, replace = false) {
  let hash = `#${target}`;
  if (target === 'devices') {
    if (currentDeviceFilter !== 'all') hash += `/${currentDeviceFilter}`;
    const search = document.getElementById('deviceSearchInput')?.value.trim();
    if (search) hash += '?' + new URLSearchParams({q: search});
  }
  if (window.location.hash !== hash) {
    if (replace) window.history.replaceState(null, '', hash);
    else window.history.pushState(null, '', hash);
  }
}

function restoreWorkspace() {
  const [fragment, query] = window.location.hash.slice(1).split('?');
  const [section, filter] = fragment.split('/');
  const legacyFilter = section.startsWith('filter-') ? section.slice(7) : '';
  const path = window.location.pathname.slice(1);
  const target = legacyFilter || section === 'lan-assets' ? 'devices' : section || path || 'overview';
  if (target === 'devices') {
    const restoredFilter = legacyFilter || filter;
    const search = document.getElementById('deviceSearchInput');
    const restoredSearch = new URLSearchParams(query).get('q')?.slice(0, 160) || '';
    if (search) search.value = restoredSearch;
    currentDeviceSearch = restoredSearch.trim().toLowerCase();
    selectDeviceFilter(DEVICE_FILTERS.has(restoredFilter) ? restoredFilter : 'all', false, false);
  }
  navigateSidebar(target, null, false);
}

function renderDeviceLookup() {
  const input = document.getElementById('deviceLookupInput');
  const result = document.getElementById('deviceLookupResults');
  const query = input.value.trim().toLowerCase();
  const rows = buildUnifiedDeviceRows();
  deviceLookupRows = rows.filter(row => query
    ? [row.name, row.ip, row.mac, row.vendor].some(value => String(value || '').toLowerCase().includes(query))
    : row.monitored && !row.archived
  ).sort((a, b) => Number(b.ip === query) - Number(a.ip === query) || Number(a.archived) - Number(b.archived)).slice(0, 8);
  if (!deviceLookupRows.length) {
    result.textContent = query ? 'No matching devices.' : 'No monitored devices yet.';
    return;
  }
  result.innerHTML = deviceLookupRows.map((row, index) => `
    <button class="lookup-result" type="button" data-lookup-index="${index}">
      <span><strong>${esc(row.name)}</strong><small class="mono">${esc(row.ip || row.mac || '—')}</small></span>
      <span class="lookup-result-status">${row.archived ? 'Archived' : row.online ? 'Online' : row.status === 'unknown' ? 'Checking' : 'Offline'}</span>
    </button>
  `).join('');
}

function openDeviceLookup() {
  const dialog = document.getElementById('deviceLookupDialog');
  if (dialog.open) return;
  document.getElementById('deviceLookupInput').value = '';
  renderDeviceLookup();
  dialog.showModal();
}

function openLookupDevice(index) {
  const device = deviceLookupRows[index];
  if (!device) return;
  const search = document.getElementById('deviceSearchInput');
  search.value = device.ip || device.mac || device.name;
  currentDeviceSearch = search.value.toLowerCase();
  selectDeviceFilter(device.archived ? 'archived' : 'all', false, false);
  document.getElementById('deviceLookupDialog').close();
  navigateSidebar('devices');
  search.focus({preventScroll: true});
}

function renderTelemetryConnection() {
  const state = document.getElementById('telemetryState');
  const status = document.getElementById('liveStatusText');
  const time = document.getElementById('telemetryUpdatedAt');
  const fresh = lastDashboardUpdate > 0 && Date.now() - lastDashboardUpdate < 35000;
  const mode = fresh ? (gameEventStreamConnected ? 'live' : 'polling')
    : (!lastDashboardUpdate && !snapshotFailed ? 'connecting' : 'offline');
  const liveLabel = realtimeTransport === 'ws' ? 'Live (WebSocket)' : 'Live updates';
  if (state && (state.dataset.state !== mode || (mode === 'live' && status && status.textContent !== liveLabel))) {
    state.dataset.state = mode;
    const label = {live: liveLabel, polling: 'Polling', offline: 'Connection lost', connecting: 'Connecting'}[mode];
    if (status) status.textContent = label;
    const ticker = document.getElementById('alertLiveTicker');
    if (ticker) ticker.textContent = label;
    renderExecutiveBanner();
  }
  if (lastDashboardSample) {
    const stamp = new Date(lastDashboardSample);
    const formatted = `${fresh ? 'Updated' : 'Last update'} ${stamp.toLocaleTimeString()}`;
    if (time.textContent !== formatted) {
      time.textContent = formatted;
      time.dateTime = stamp.toISOString();
      time.title = stamp.toLocaleString();
    }
    time.hidden = false;
  }
}

function noteDashboardUpdate(timestamp) {
  lastDashboardUpdate = Date.now();
  const sample = Date.parse(timestamp);
  if (Number.isFinite(sample)) lastDashboardSample = Math.max(lastDashboardSample, sample);
  renderTelemetryConnection();
}

function renderAll() {
  renderExecutiveBanner();
  renderOverviewAndLanCardsAndList();
  renderAlertsCenter();
  renderRouterSection();
  renderIspSection();
  renderPingGraphSection();
  if (typeof renderNmapDeviceChips === 'function') {
    renderNmapDeviceChips();
  }
  if (typeof renderTopologySection === 'function') {
    renderTopologySection();
  }
  if (typeof renderGamingSection === 'function') {
    renderGamingSection();
  }
  if (typeof renderFacebookSection === 'function') {
    renderFacebookSection();
  }
  renderTimeline();
}

let bootOverlayDismissed = false;

function updateBootOverlay(boot) {
  if (!boot || bootOverlayDismissed) return;
  const msgEl = document.getElementById('appBootMessage');
  const barEl = document.getElementById('appBootBarFill');
  const pctEl = document.getElementById('appBootPctLabel');
  const hostEl = document.getElementById('appBootHostChip');
  const gwEl = document.getElementById('appBootGatewayChip');
  const onlineEl = document.getElementById('appBootOnlineChip');
  const pct = Math.max(8, Math.min(100, Number(boot.progressPct || 14)));
  if (msgEl && boot.message) msgEl.textContent = boot.message;
  if (barEl) barEl.style.width = `${pct}%`;
  if (pctEl) pctEl.textContent = `${pct}% · Dynamic DHCP Mode`;
  if (hostEl && boot.hostIp) hostEl.textContent = `Host: ${boot.hostIp}`;
  if (gwEl && boot.gatewayIp) gwEl.textContent = `Gateway: ${boot.gatewayIp}`;
  if (onlineEl && (boot.onlineDevices || boot.ready)) {
    onlineEl.textContent = `Online: ${Number(boot.onlineDevices || 0)} devices`;
  }
}

function dismissBootOverlay() {
  bootOverlayDismissed = true;
  const overlay = document.getElementById('appBootOverlay');
  if (overlay) overlay.classList.add('is-hidden');
}

async function runStartupBootFlow() {
  const overlay = document.getElementById('appBootOverlay');
  if (!overlay) {
    await loadInitialState();
    return;
  }
  const safetyTimer = setTimeout(() => dismissBootOverlay(), 9500);
  try {
    let boot = await apiJson('/api/boot-status').catch(() => null);
    if (boot) updateBootOverlay(boot);
    if (!boot || (!boot.running && !boot.ready)) {
      boot = await apiJson('/api/network/bootstrap', {
        method: 'POST',
        body: JSON.stringify({ force: false })
      }).catch(() => boot);
      if (boot) updateBootOverlay(boot);
    }
    const deadline = Date.now() + 8500;
    while (!bootOverlayDismissed && boot && !boot.ready && Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 550));
      boot = await apiJson('/api/boot-status').catch(() => boot);
      if (boot) updateBootOverlay(boot);
    }
    await loadInitialState();
    if (boot) updateBootOverlay({ ...boot, progressPct: 100 });
  } catch (_) {
    await loadInitialState();
  } finally {
    clearTimeout(safetyTimer);
    setTimeout(() => dismissBootOverlay(), 220);
  }
}

async function syncDynamicIpsNow() {
  const btn = document.getElementById('btnSyncDynamicIps');
  const feedback = document.getElementById('dashboardRefreshFeedback');
  if (btn) btn.disabled = true;
  if (feedback) feedback.textContent = 'Syncing dynamic DHCP IPs…';
  try {
    await apiJson('/api/network/bootstrap', {
      method: 'POST',
      body: JSON.stringify({ force: true })
    });
    const deadline = Date.now() + 9000;
    let boot = null;
    while (Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 600));
      boot = await apiJson('/api/boot-status').catch(() => null);
      if (boot && boot.ready && !boot.running) break;
    }
    await loadInitialState();
    if (feedback) {
      feedback.textContent = boot?.message || 'Dynamic IPs updated';
    }
  } catch (err) {
    if (feedback) feedback.textContent = err.message || 'Dynamic IP sync failed';
  } finally {
    if (btn) btn.disabled = false;
  }
}

function loadInitialState() {
  if (dashboardSnapshotRequest) return dashboardSnapshotRequest;
  const revision = gameActivityRevision;
  const refreshButton = document.getElementById('btnRefreshDashboard');
  if (refreshButton) refreshButton.disabled = true;
  dashboardSnapshotRequest = apiJson('/api/status').then(data => {
    const { gameActivity, isp, ...state } = data;
    appState = { ...appState, ...state };
    applyIspSnapshot(isp);
    if (revision === gameActivityRevision) applyGameActivitySnapshot(gameActivity);
    snapshotFailed = false;
    noteDashboardUpdate(data.timestamp);
    renderAll();
    return true;
  }).catch(err => {
    snapshotFailed = true;
    renderTelemetryConnection();
    console.error('Failed to load status:', err);
    return false;
  }).finally(() => {
    dashboardSnapshotRequest = null;
    if (refreshButton) refreshButton.disabled = false;
  });
  return dashboardSnapshotRequest;
}

async function refreshDashboardManually() {
  const feedback = document.getElementById('dashboardRefreshFeedback');
  feedback.textContent = 'Refreshing…';
  feedback.textContent = await loadInitialState() ? 'Data refreshed' : 'Refresh failed. Try again.';
}

function sendWsCommand(command) {
  if (!realtimeSocket || realtimeSocket.readyState !== WebSocket.OPEN) return false;
  try {
    realtimeSocket.send(JSON.stringify(command));
    return true;
  } catch (_) {
    return false;
  }
}

function dispatchRealtimeEvent(eventType, payload, browserReceivedAt = Date.now()) {
  if (!eventType) return;
  if (eventType === 'pong' || eventType === 'keepalive') {
    noteDashboardUpdate(new Date().toISOString());
    return;
  }
  if (eventType === 'snapshot') {
    const { gameActivity, isp, ...state } = payload || {};
    appState = { ...appState, ...state };
    applyIspSnapshot(isp);
    applyGameActivitySnapshot(gameActivity);
    noteDashboardUpdate(state.timestamp);
    renderAll();
    return;
  }
  if (eventType === 'boot_progress') {
    if (payload) updateBootOverlay(payload);
    return;
  }
  if (eventType === 'sensor_status') {
    if (payload && appState.gameActivity) {
      if (payload.sensorStatus) appState.gameActivity.sensorStatus = payload.sensorStatus;
      if (payload.wiresharkStatus) appState.gameActivity.wiresharkStatus = payload.wiresharkStatus;
      noteDashboardUpdate(new Date().toISOString());
      renderGamingSection();
      if (typeof renderFacebookSection === 'function') renderFacebookSection();
    }
    return;
  }
  if (eventType === 'game_activity') {
    applyGameActivitySnapshot(payload);
    renderGamingSection();
    if (typeof renderFacebookSection === 'function') renderFacebookSection();
    return;
  }
  if (eventType === 'telemetry') {
    const { gameActivity, isp, bootStatus, ...d } = payload || {};
    if (bootStatus) updateBootOverlay(bootStatus);
    appState = { ...appState, ...d };
    applyIspSnapshot(isp);
    applyGameActivitySnapshot(gameActivity);
    noteDashboardUpdate(d.timestamp);
    if (typeof pushTerminalTick === 'function' && Array.isArray(d.devices)) {
      const up = d.devices.filter(x => x.alive).length;
      const down = d.devices.filter(x => x.status === 'offline').length;
      pushTerminalTick(
        down > 0 ? 'WARNING' : 'LIVE',
        'DEVICE_CYCLE',
        '',
        `Checked ${d.devices.length} monitored device(s): ${up} online, ${down} down.`
      );
    }
    renderAll();
    return;
  }
  if (eventType === 'inventory_update') {
    const d = payload || {};
    if (d.inventory) appState.networkInventory = d.inventory;
    if (d.events) appState.networkEvents = d.events;
    if (d.devices) appState.devices = d.devices;
    if (d.routers) appState.routers = d.routers;
    if (d.activeAlerts) appState.activeAlerts = d.activeAlerts;
    if (d.alertStats) appState.alertStats = d.alertStats;
    if (d.lastDiscoveryAt) appState.lastDiscoveryAt = d.lastDiscoveryAt;
    renderAll();
    return;
  }
  if (eventType === 'router_update') {
    const d = payload || {};
    appState.router = d;
    if (Array.isArray(d.fleet)) appState.routers = d.fleet;
    renderExecutiveBanner();
    renderRouterSection();
    return;
  }
  if (eventType === 'isp_update') {
    const isp = payload || {};
    applyIspSnapshot(isp);
    noteDashboardUpdate(isp.probeTimestamp);
    if (typeof pushTerminalTick === 'function') {
      const live = isp.liveThroughput || {};
      pushTerminalTick(
        isp.overallHealth === 'OUTAGE' ? 'CRITICAL' : (isp.overallHealth === 'DEGRADED' ? 'WARNING' : 'LIVE'),
        'ISP_PING',
        '',
        `Internet response: ${isp.tier1LatencyMs ?? '--'} ms | Router: ${isp.wanGatewayLatencyMs ?? '--'} ms | DNS: ${isp.dnsResolutionMs ?? '--'} ms | Monitor traffic: ${fmtMbps(live.rxMbps)} ↓ / ${fmtMbps(live.txMbps)} ↑ | Unanswered probes: ${isp.probeFailurePct ?? '—'}%`
      );
    }
    renderExecutiveBanner();
    renderIspSection();
    renderPingGraphSection();
    return;
  }
  if (eventType === 'topology_update') {
    appState.topology = payload;
    if (typeof renderTopologySection === 'function') renderTopologySection();
    return;
  }
  if (eventType === 'game_detected') {
    const d = payload || {};
    const endedLookup = [];
    if (Array.isArray(d.endedSessionIds) && d.endedSessionIds.length) {
      const activeList = (appState.gameActivity && Array.isArray(appState.gameActivity.logs))
        ? appState.gameActivity.logs.filter(s => s && s.isActive)
        : [];
      const activeById = new Map(activeList.map(s => [s.id, s]));
      for (const sid of d.endedSessionIds) {
        const found = activeById.get(sid);
        if (found) endedLookup.push(found);
      }
    }
    applyGameActivitySnapshot(d.gameActivity);
    applyLiveGameDetection(d.detection);
    applyEndedGameSessions(d.endedSessionIds);
    noteDashboardUpdate(d.detection?.timestamp || new Date().toISOString());
    renderGamingSection();
    if (typeof renderFacebookSection === 'function') renderFacebookSection();
    if (d.detection && typeof isFacebookDetection === 'function' && isFacebookDetection(d.detection.gameId) && typeof renderFacebookEventTiming === 'function') {
      renderFacebookEventTiming(d.detection, browserReceivedAt, Date.now());
    }
    if (d.gameActivity) renderGatewayClients();
    if (d.detection && !d.updated && !d.gameActivity) {
      if (!sendWsCommand({ action: 'refresh_activity' })) refreshGameActivityAuto(true);
    }
    if (typeof pushTerminalTick === 'function') {
      if (d.detection && (!d.updated || d.detection.isBlocked)) {
        const det = d.detection;
        const status = det.isBlocked ? 'BLOCKED' : (det.isActive === false ? 'ENDED' : 'ACTIVE');
        const whereParts = [det.deviceName || det.ip, det.connectedTo || det.routerIp, det.zoneLabel].filter(Boolean);
        const whenStr = det.timestamp ? new Date(det.timestamp).toLocaleTimeString() : new Date().toLocaleTimeString();
        const methodInfo = [det.detectionMethod, det.matchedIndicator].filter(Boolean).join(' · ');
        pushTerminalTick(
          det.isBlocked ? 'CRITICAL' : 'WARNING',
          det.isBlocked ? 'GAME_BLOCKED' : 'GAME_DETECTED',
          '',
          `${det.gameIcon || '🎮'} ${det.gameName || det.gameId} | When: ${whenStr} | Where: ${whereParts.join(' → ')} | Status: ${status}${methodInfo ? ` (${methodInfo})` : ''}`,
          det.ip || ''
        );
      }
      const endedSessions = Array.isArray(d.endedSessions) && d.endedSessions.length ? d.endedSessions : endedLookup;
      for (const s of endedSessions) {
        const whereParts = [s.deviceName || s.ip, s.connectedTo || s.routerIp, s.zoneLabel].filter(Boolean);
        const whenStr = new Date().toLocaleTimeString();
        pushTerminalTick(
          'INFO',
          'GAME_ENDED',
          '',
          `${s.gameIcon || '🎮'} ${s.gameName || s.gameId} | When: ${whenStr} | Where: ${whereParts.join(' → ')} | Status: ENDED → Saved to History Logs`,
          s.ip || ''
        );
      }
    }
    if (
      currentWorkspace === 'events' &&
      typeof loadHistoryLogs === 'function' &&
      (d.detection || (Array.isArray(d.endedSessionIds) && d.endedSessionIds.length > 0))
    ) {
      loadHistoryLogs(false);
    }
    return;
  }
  if (['new_alert', 'resolved_alert', 'alert_updated', 'alert_dismissed'].includes(eventType)) {
    if (!sendWsCommand({ action: 'refresh_snapshot' })) loadInitialState();
    return;
  }
  if (eventType === 'network_event') {
    if (typeof pushLiveNetworkEvent === 'function') pushLiveNetworkEvent(payload);
    return;
  }
  if (eventType === 'events_cleared') {
    appState.networkEvents = [];
    if (typeof liveTerminalTicks !== 'undefined') liveTerminalTicks = [];
    if (typeof renderTimeline === 'function') renderTimeline();
    if (typeof loadHistoryLogs === 'function' && currentWorkspace === 'events') loadHistoryLogs(false);
    return;
  }
  if (eventType === 'wan_throughput') {
    applyLiveIspTelemetry({ liveThroughput: payload });
    noteDashboardUpdate(payload?.timestamp);
    renderLiveIspTelemetry();
    return;
  }
  if (eventType === 'router_wan_throughput') {
    applyLiveIspTelemetry({ routerWanThroughput: payload });
    renderLiveIspTelemetry();
    return;
  }
  if (eventType === 'speedtest_progress') {
    handleSpeedTestProgress(payload);
    return;
  }
  if (eventType === 'speedtest_result') {
    const st = payload || {};
    if (!appState.isp) appState.isp = {};
    appState.isp.lastSpeedTest = st;
    handleSpeedTestProgress({
      ...st,
      phase: 'complete',
      currentMbps: st.downloadMbps,
      downloadMbps: st.downloadMbps,
      uploadMbps: st.uploadMbps,
      pingMs: st.pingMs,
      jitterMs: st.jitterMs,
      rating: st.rating,
      progressPct: 100,
      message: st.rating || 'Speed test complete'
    });
    renderIspSection();
    return;
  }
  if (eventType === 'portscan_progress') {
    if (typeof handlePortScanProgress === 'function') handlePortScanProgress(payload);
    return;
  }
  if (eventType === 'portscan_complete') {
    if (typeof renderNmapScanReport === 'function') renderNmapScanReport(payload);
  }
}

function initSseFallbackStream() {
  if (!window.EventSource) return;
  realtimeTransport = 'sse';
  const es = new EventSource('/api/events');
  es.addEventListener('open', () => {
    gameEventStreamConnected = true;
    renderTelemetryConnection();
  });
  es.addEventListener('error', () => {
    gameEventStreamConnected = false;
    renderTelemetryConnection();
    refreshGameActivityAuto();
  });
  const sseEvents = [
    'snapshot', 'boot_progress', 'sensor_status', 'game_activity', 'telemetry',
    'inventory_update', 'router_update', 'isp_update', 'topology_update',
    'game_detected', 'new_alert', 'resolved_alert', 'alert_updated', 'alert_dismissed',
    'network_event', 'events_cleared', 'wan_throughput', 'router_wan_throughput',
    'speedtest_progress', 'speedtest_result', 'portscan_progress', 'portscan_complete'
  ];
  sseEvents.forEach(evName => {
    es.addEventListener(evName, e => {
      const browserReceivedAt = Date.now();
      try {
        dispatchRealtimeEvent(evName, e.data ? JSON.parse(e.data) : {}, browserReceivedAt);
      } catch (_) {}
    });
  });
}

function initEventStream() {
  if (typeof WebSocket !== 'function') {
    initSseFallbackStream();
    return;
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${proto}//${window.location.host}/ws/events`;
  let opened = false;
  try {
    const ws = new WebSocket(wsUrl);
    realtimeSocket = ws;
    ws.addEventListener('open', () => {
      opened = true;
      wsEverConnected = true;
      wsReconnectDelayMs = 500;
      realtimeTransport = 'ws';
      gameEventStreamConnected = true;
      renderTelemetryConnection();
      if (realtimePingTimer) clearInterval(realtimePingTimer);
      realtimePingTimer = setInterval(() => sendWsCommand({ action: 'ping' }), 25000);
    });
    ws.addEventListener('message', event => {
      const browserReceivedAt = Date.now();
      try {
        const frame = JSON.parse(event.data);
        if (frame && frame.event) dispatchRealtimeEvent(frame.event, frame.data, browserReceivedAt);
      } catch (_) {}
    });
    ws.addEventListener('close', ev => {
      if (realtimePingTimer) {
        clearInterval(realtimePingTimer);
        realtimePingTimer = null;
      }
      realtimeSocket = null;
      gameEventStreamConnected = false;
      renderTelemetryConnection();
      if (ev.code === 4401) {
        window.location.assign('/login/?next=' + encodeURIComponent(window.location.pathname + window.location.hash));
        return;
      }
      if (!opened && !wsEverConnected) {
        initSseFallbackStream();
        return;
      }
      const delay = wsReconnectDelayMs;
      wsReconnectDelayMs = Math.min(5000, Math.round(wsReconnectDelayMs * 1.6));
      setTimeout(initEventStream, delay);
    });
    ws.addEventListener('error', () => {
      // Close handler manages reconnect or SSE fallback cleanly.
    });
  } catch (_) {
    initSseFallbackStream();
  }
}

async function promoteLanDeviceAsInfra(ip, mac, encodedName) {
  const rawName = encodedName ? decodeURIComponent(encodedName) : ip;
  const cleanName =
    rawName && !/^unknown|^generic/i.test(rawName)
      ? rawName
      : `Deployed AP · ${ip}`;
  const defaultRole = /deco|router|gateway|mikrotik|edgerouter/i.test(cleanName)
    ? 'router'
    : 'ap';
  if (
    !window.confirm(
      `Track "${cleanName}" (${ip}) as a Monitored ${
        defaultRole === 'router' ? 'Router / Mesh Node' : 'Access Point'
      }?\n\nThis pins it for continuous real-time uptime & latency checks.`
    )
  ) {
    return;
  }
  try {
    const res = await dashboardFetch('/api/devices', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: cleanName,
        ip,
        mac: mac || '',
        type: defaultRole,
        manual: true,
        critical: true,
        location: 'LAN · Promoted Infrastructure',
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      window.alert(data.error || `Failed to track ${ip} (${res.status})`);
      return;
    }
    if (data && data.id) {
      await dashboardFetch(`/api/devices/${encodeURIComponent(data.id)}/probe`, {
        method: 'POST',
      }).catch(() => {});
    }
    if (typeof loadInitialState === 'function') {
      await loadInitialState();
    } else {
      renderAll();
    }
  } catch (err) {
    window.alert(err.message || `Failed to track ${ip}`);
  }
}

async function deleteMonitoredDevice(deviceId, encodedName, ip) {
  const label =
    (encodedName ? decodeURIComponent(encodedName) : '') || ip || deviceId;
  if (
    !window.confirm(
      `Remove "${label}"${ip ? ` (${ip})` : ''} from Monitored Infrastructure?\n\nUse this for pulled-out or decommissioned APs/routers. Active alerts for this device will be cleared.`
    )
  ) {
    return;
  }
  try {
    const res = await dashboardFetch(
      `/api/devices/${encodeURIComponent(deviceId)}`,
      { method: 'DELETE' }
    );
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      window.alert(data.error || `Failed to remove ${label} (${res.status})`);
      return;
    }
    if (typeof loadInitialState === 'function') {
      await loadInitialState();
    } else {
      renderAll();
    }
  } catch (err) {
    window.alert(err.message || `Failed to remove ${label}`);
  }
}

async function removeRouterFromFleet(ip) {
  const dev = (appState.devices || []).find(d => d.ip === ip);
  if (!dev || !dev.id) {
    window.alert(
      `Router ${ip} does not have a removable monitored device entry.`
    );
    return;
  }
  await deleteMonitoredDevice(
    dev.id,
    encodeURIComponent(dev.name || ip),
    ip
  );
}

document.addEventListener('DOMContentLoaded', () => {
  const html = document.documentElement;
  const savedTheme = localStorage.getItem('pulse_theme');
  if (savedTheme === 'light' || savedTheme === 'dark') {
    html.setAttribute('data-theme', savedTheme);
  }
  const themeIconEl = document.getElementById('themeIcon');
  if (themeIconEl) {
    themeIconEl.textContent =
      html.getAttribute('data-theme') === 'light' ? '🌙' : '☀️';
  }

  const themeBtn = document.getElementById('btnThemeToggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const next =
        html.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      html.setAttribute('data-theme', next);
      localStorage.setItem('pulse_theme', next);
      if (themeIconEl) {
        themeIconEl.textContent = next === 'light' ? '🌙' : '☀️';
      }
      if (typeof renderPingGraphSection === 'function') {
        renderPingGraphSection();
      }
      if (typeof drawWanLiveChart === 'function') {
        drawWanLiveChart();
      }
    });
  }

  const savedCvd = localStorage.getItem('pulse_cvd') === 'true';
  const cvdLabelEl = document.getElementById('cvdModeLabel');
  if (savedCvd) {
    html.setAttribute('data-cvd', 'true');
    if (cvdLabelEl) cvdLabelEl.textContent = 'Colors: Safe';
  }
  const cvdBtn = document.getElementById('btnCvdToggle');
  if (cvdBtn) {
    cvdBtn.addEventListener('click', () => {
      const isOn = html.getAttribute('data-cvd') === 'true';
      const next = !isOn;
      if (next) {
        html.setAttribute('data-cvd', 'true');
      } else {
        html.removeAttribute('data-cvd');
      }
      localStorage.setItem('pulse_cvd', String(next));
      if (cvdLabelEl) {
        cvdLabelEl.textContent = next ? 'Colors: Safe' : 'Colors: Auto';
      }
      if (typeof renderPingGraphSection === 'function') {
        renderPingGraphSection();
      }
      if (typeof drawWanLiveChart === 'function') {
        drawWanLiveChart();
      }
    });
  }

  const sidebarMedia = window.matchMedia('(max-width: 960px)');
  sidebarMedia.addEventListener('change', () => closeMobileSidebar());
  const lookupInput = document.getElementById('deviceLookupInput');
  if (lookupInput) {
    lookupInput.addEventListener('input', renderDeviceLookup);
    lookupInput.addEventListener('keydown', event => {
      if (event.key === 'Enter' && deviceLookupRows.length) {
        event.preventDefault();
        openLookupDevice(0);
      }
    });
  }
  const lookupResults = document.getElementById('deviceLookupResults');
  if (lookupResults) {
    lookupResults.addEventListener('click', event => {
      const entry = event.target.closest('[data-lookup-index]');
      if (entry) openLookupDevice(Number(entry.dataset.lookupIndex));
    });
  }
  const settings = document.getElementById('headerSettings');
  document.addEventListener('click', event => {
    if (settings && settings.open && (!settings.contains(event.target) || event.target.closest('#btnRouterConfig, #btnWizard, #btnWallMode'))) settings.open = false;
  });
  document.addEventListener('keydown', event => {
    if (event.defaultPrevented) return;
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      openDeviceLookup();
    } else if (event.key === 'Escape' && document.getElementById('appSidebar')?.classList.contains('open')) {
      closeMobileSidebar(true);
    } else if (event.key === 'Escape' && settings && settings.open) {
      settings.open = false;
      settings.querySelector('summary')?.focus();
    }
  });
  window.addEventListener('hashchange', restoreWorkspace);
  restoreWorkspace();
  initEventStream();
  void runStartupBootFlow();
  if (typeof loadNmapCatalog === 'function') {
    loadNmapCatalog();
  }
  setInterval(() => {
    if (!document.hidden && !(gameEventStreamConnected && realtimeTransport === 'ws')) loadInitialState();
  }, 15000);
  setInterval(renderTelemetryConnection, 2000);
  let livePollInProgress = false;
  setInterval(async () => {
    if (document.hidden) return;
    const hostAge = Date.now() - Date.parse(appState.isp?.liveThroughput?.timestamp || '');
    if (gameEventStreamConnected && hostAge < 4000) return;
    renderLiveIspTelemetry();
    if (livePollInProgress) return;
    livePollInProgress = true;
    try {
      applyLiveIspTelemetry(await apiJson('/api/isp/live'));
      renderLiveIspTelemetry();
    } catch (_) {
      // Stale readouts stay blank until telemetry resumes.
    } finally {
      livePollInProgress = false;
    }
  }, 2000);
  setInterval(() => {
    if (
      currentWorkspace === 'events' && !document.hidden && !gameEventStreamConnected &&
      typeof eventsAutoRefresh !== 'undefined' &&
      eventsAutoRefresh &&
      typeof refreshNetworkLogsNow === 'function'
    ) {
      refreshNetworkLogsNow();
    }
  }, 5000);
  window.addEventListener('resize', () => {
    if (appState.isp && appState.isp.pingGraph) {
      drawPingChart(
        appState.isp.pingGraph.targets || [],
        appState.isp.pingGraph.timeseries || {}
      );
    }
  });
});
