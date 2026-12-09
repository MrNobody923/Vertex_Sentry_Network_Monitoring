/**
 * Vertex Sentry — Facebook Activity Detector
 * Tracks Facebook App and Facebook Website sessions while isolating Messenger traffic.
 */

let facebookActivityFilter = 'active';
let facebookActivitySearch = '';
let facebookTerminalUserScrolledUp = false;
let lastFacebookTerminalSignature = '';
let lastFacebookLivePanelSignature = '';
let lastFacebookBlocksSignature = '';

function renderFacebookEventTiming(detection, browserReceivedAt, dashboardUpdatedAt) {
  const label = document.getElementById('fbTimingEvent');
  const stages = document.getElementById('fbTimingStages');
  if (!label || !stages) return;
  const detMac = detection.mac || '';
  label.textContent = [detection.gameName, detection.ip, detMac && `MAC ${detMac}`, detection.detectionMethod]
    .filter(Boolean)
    .join(' · ');
  const timing = detection.timing || {};
  const steps = [
    ['Sensor observed', timing.observedAtMs],
    ['Server received', timing.receivedAtMs],
    ['Server published', timing.publishedAtMs],
    ['Browser received', browserReceivedAt],
    ['Dashboard updated', dashboardUpdatedAt],
  ];
  let previous = null;
  stages.textContent = steps.map(([name, value]) => {
    if (!Number.isSafeInteger(value) || value <= 0 || value > 253402300799999) {
      previous = null;
      return name + '   unavailable';
    }
    const delta = previous === null ? '' : value < previous ? '   (clocks out of order)' : `   (+${value - previous} ms)`;
    previous = value;
    return name + '   ' + new Date(value).toISOString() + delta;
  }).join('\n');
}

function setFacebookActivityFilter(filter) {
  facebookActivityFilter = filter || 'all';
  document.querySelectorAll('#facebookFilterTabs [data-fb-filter]').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-fb-filter') === facebookActivityFilter);
  });
  lastFacebookTerminalSignature = '';
  renderFacebookSection();
}

function handleFacebookActivitySearch(value) {
  facebookActivitySearch = String(value || '').trim().toLowerCase();
  lastFacebookTerminalSignature = '';
  renderFacebookSection();
}

function ensureFacebookTerminalScrollListener(el) {
  if (!el || el.dataset.scrollBound === '1') return;
  el.dataset.scrollBound = '1';
  el.addEventListener('scroll', () => {
    const dist = el.scrollHeight - el.scrollTop - el.clientHeight;
    facebookTerminalUserScrolledUp = dist > 40;
  });
}

function scrollFacebookTerminalToBottom(force = false) {
  const el = document.getElementById('facebookTerminalContainer');
  if (!el) return;
  if (force) facebookTerminalUserScrolledUp = false;
  if (!facebookTerminalUserScrolledUp) {
    el.scrollTop = el.scrollHeight;
  }
}

function renderFacebookSensorBanner(data, onlineCount) {
  const bar = document.getElementById('fbSensorStatusBar');
  const badge = document.getElementById('fbSensorPulseBadge');
  const capBadge = document.getElementById('fbCaptureBadge');
  const line = document.getElementById('fbSensorTelemetryLine');
  const hintLine = document.getElementById('fbCoverageHintLine');
  const setupBtn = document.getElementById('btnFbSetupRouterDns');
  if (!badge || !line) return;

  const s = data.sensorStatus || {};
  const ws = data.wiresharkStatus || {};
  const coverage = data.coverage || {};
  const recentDnsCount = (coverage.recentDnsIps || []).length;
  const endpointCount = (coverage.endpointIps || []).length;
  const localActive = ws.activeInterfaceCount == null ? Boolean(ws.active && !ws.tzspActive) : ws.activeInterfaceCount > 0;
  const captureActive = ws.enabled !== false && (localActive || ws.tzspActive);

  if (capBadge) {
    if (ws.enabled === false) {
      capBadge.className = 'status-pill warning';
      capBadge.textContent = 'DPI Paused';
    } else if (localActive || ws.tzspActive) {
      capBadge.className = 'status-pill online';
      capBadge.textContent = `QUIC + TLS DPI Live · ${Number(ws.packetsCaptured || 0).toLocaleString()} pkts`;
    } else {
      capBadge.className = 'status-pill warning';
      capBadge.textContent = 'DPI Standby';
    }
  }

  const hostIps = new Set([s.dnsHost, s.hotspotIp, '127.0.0.1', '::1']);
  const remoteActivity = Boolean(s.dnsHost && (data.logs || []).some(item =>
    item?.ip && !hostIps.has(item.ip) && item.isActive && !item.hintType && !item.portHint && isFacebookDetection(item.gameId)
  ));
  const hasReports = remoteActivity || recentDnsCount > 0 || endpointCount > 0;
  bar?.classList.toggle('warn', !hasReports);
  badge.className = `status-pill ${hasReports ? 'online' : 'warning'}`;
  badge.textContent = hasReports ? 'Client telemetry received'
    : s.sensorOnline || captureActive ? 'Waiting for client telemetry' : 'Sensor offline';
  line.textContent = `${onlineCount} devices in online inventory, ${recentDnsCount} remote DNS clients, ${endpointCount} reporting endpoints in the last 90 seconds.`;
  if (hintLine) {
    hintLine.textContent = hasReports
      ? 'A device appears in the activity list when a sensor reports a matching Facebook signal.'
      : 'Open Device visibility to check which devices have reported a signal. Inventory alone cannot establish Facebook use.';
  }
  if (setupBtn) setupBtn.style.display = s.sensorOnline && s.dnsForwardingEnabled && !recentDnsCount ? 'inline-flex' : 'none';
}

function renderActiveFacebookLivePanel(activeLogs) {
  const panel = document.getElementById('activeFacebookLivePanel');
  if (!panel) return;
  if (deferDashboardControlRender(panel, () => renderActiveFacebookLivePanel(activeLogs))) return;
  if (!Array.isArray(activeLogs) || !activeLogs.length) {
    if (lastFacebookLivePanelSignature !== 'empty') {
      lastFacebookLivePanelSignature = 'empty';
      panel.style.display = 'none';
      panel.innerHTML = '';
    }
    return;
  }
  const structSig = activeLogs
    .map(item => {
      const mac = item.mac || '';
      return [
        item.id,
        item.gameId,
        item.ip,
        mac,
        item.deviceName,
        item.deviceType,
        item.connectedTo,
        item.player,
        item.matchedIndicator,
        item.detectionMethod,
        gameSessionStatus(item),
        isMonitorOnlyDetection(item.gameId, item)
      ].join(':');
    })
    .join('|');

  if (structSig === lastFacebookLivePanelSignature && panel.style.display === 'block') {
    for (const item of activeLogs) {
      if (!item.id) continue;
      const tsEl = panel.querySelector(`[data-fb-live-ts="${CSS.escape(String(item.id))}"]`);
      if (tsEl) {
        const nextTs = formatTerminalTime(item.timestamp, 8);
        if (tsEl.textContent !== nextTs) tsEl.textContent = nextTs;
      }
    }
    return;
  }
  lastFacebookLivePanelSignature = structSig;
  panel.style.display = 'block';
  panel.innerHTML = `
    <div class="game-section-panel amber">
      <div class="game-panel-head">
        <span class="game-panel-title">Active Facebook Sessions (${activeLogs.length})</span>
      </div>
      <div class="game-panel-rows">
        ${activeLogs
          .map(item => {
            const mac = item.mac || '';
            return `
          <div class="game-panel-row">
            <div class="game-row-info">
              <div class="game-row-title">
                <span>${esc(item.gameName)}</span>
                <span class="status-pill warning">${esc(gameSessionStatus(item))}</span>
              </div>
              <div class="game-row-sub">
                <strong>${esc(item.deviceName)}</strong> · IP: <span class="mono">${esc(item.ip)}</span>${mac ? ` · MAC: <span class="mono">${esc(mac)}</span>` : ''}${item.deviceType ? ` · ${esc(item.deviceType)}` : ''} · Via <strong>${esc(item.connectedTo || 'Connection unknown')}</strong>
              </div>
              ${item.player ? `<div class="game-row-sub">Windows account <strong>${esc(item.player)}</strong></div>` : ''}
              <div class="game-row-indicator">
                Signal: <span class="mono">${esc(item.matchedIndicator || '—')}</span> · ${esc(item.detectionMethod || 'Network Detection')} · Last active: <strong data-fb-live-ts="${esc(item.id || '')}">${esc(formatTerminalTime(item.timestamp, 8))}</strong>
              </div>
            </div>
            <div class="game-row-actions">
              ${isMonitorOnlyDetection(item.gameId, item) ? (isVipProtectedItem(item) ? '<span class="status-pill online">VIP · Protected</span>' : '') : `
                <button type="button" class="btn btn-secondary btn-sm game-btn-danger" onclick="shutOffGameSession(${inlineString(item.id)}, ${inlineString(item.ip)}, ${inlineString(item.gameId)}, 'device_throttle')">Limit Bandwidth</button>
                <button type="button" class="btn btn-secondary btn-sm game-btn-warn" onclick="shutOffGameSession(${inlineString(item.id)}, ${inlineString(item.ip)}, ${inlineString(item.gameId)}, 'device_wifi_cut')">Block Device Access</button>
              `}
              <button type="button" class="btn btn-secondary btn-sm" onclick="dismissGameSession(${inlineString(item.id)})">Dismiss</button>
            </div>
          </div>
        `;
          })
          .join('')}
      </div>
    </div>
  `;
}

function renderFacebookBlocksPanel(blocks) {
  const panel = document.getElementById('facebookBlocksPanel');
  if (!panel) return;
  if (deferDashboardControlRender(panel, () => renderFacebookBlocksPanel(blocks))) return;
  if (!Array.isArray(blocks) || !blocks.length) {
    if (lastFacebookBlocksSignature !== 'empty') {
      lastFacebookBlocksSignature = 'empty';
      panel.style.display = 'none';
      panel.innerHTML = '';
    }
    return;
  }
  const blockSig = blocks
    .map(b => `${b.id}:${b.ip}:${b.mac}:${b.gameId}:${b.scope}:${b.controlStatus}:${b.expiresAt}`)
    .join('|');
  if (blockSig === lastFacebookBlocksSignature && panel.style.display === 'block') return;
  lastFacebookBlocksSignature = blockSig;
  panel.style.display = 'block';
  panel.innerHTML = `
    <div class="game-section-panel danger">
      <div class="game-panel-head">
        <span class="game-panel-title">Facebook Device Restrictions (${blocks.length})</span>
      </div>
      <div class="game-panel-rows">
        ${blocks
          .map(
            b => `
          <div class="game-panel-row">
            <div class="game-row-info">
              <div class="game-row-title">
                <span>${esc(b.deviceName || b.ip)}</span>
                <span class="status-pill ${b.controlStatus && b.controlStatus !== 'active' ? 'warning' : 'critical'}">${
                  b.controlStatus === 'restore_pending' ? 'Restore Pending'
                  : b.controlStatus === 'applying' ? 'Awaiting Verification'
                  : b.scope === 'device_throttle' ? 'Bandwidth Limited' : 'Access Blocked'
                }</span>
              </div>
              <div class="game-row-sub">
                IP: <span class="mono">${esc(b.ip)}</span>${b.mac ? ` · MAC: <span class="mono">${esc(b.mac)}</span>` : ''} · ${esc(b.gameName)}${b.expiresAt ? ` · Restore due ${esc(new Date(b.expiresAt).toLocaleString())}` : ''}
              </div>
            </div>
            <div class="game-row-actions">
              <button type="button" class="btn btn-secondary btn-xs game-btn-restore" onclick="unblockGameRule(${inlineString(b.id)})">Restore Access</button>
            </div>
          </div>
        `
          )
          .join('')}
      </div>
    </div>
  `;
}

function renderFacebookSection() {
  const data = getGameActivityData();
  const rawLogs = (data.logs || []).filter(x => x && isFacebookDetection(x.gameId));
  const fbDeviceIps = new Set(rawLogs.map(x => x.ip).filter(Boolean));
  const fbBlocks = (data.blocks || []).filter(
    b =>
      b &&
      (isFacebookDetection(b.gameId) ||
        String(b.gameName || '').toLowerCase().includes('facebook') ||
        (b.gameId === '*' && b.ip && fbDeviceIps.has(b.ip)))
  );
  const summary = data.summary || {};
  const fbSummary = data.facebookSummary || {};

  const findRule = item =>
    isMonitorOnlyDetection(item.gameId, item) ? null : fbBlocks.find(
      b =>
        (!b.controlStatus || b.controlStatus === 'active' || b.controlStatus === 'restore_pending') &&
        (b.ip === item.ip || b.ip === '*') &&
        (b.gameId === item.gameId || b.gameId === '*')
    ) || null;
  const isBlockedLog = item => {
    const rule = findRule(item);
    return Boolean(item.isBlocked || (rule && rule.controlStatus !== 'restore_pending'));
  };

  const seenIds = new Set();
  const seenActiveDeviceGame = new Set();
  const deduped = [];
  for (const item of rawLogs) {
    const key = item.id || `${item.ip}:${item.gameId}:${item.timestamp}`;
    if (seenIds.has(key)) continue;
    if (item.isActive && !isBlockedLog(item)) {
      const activeKey = `${item.ip}:${item.gameId}:${item.player || ''}`;
      if (seenActiveDeviceGame.has(activeKey)) continue;
      seenActiveDeviceGame.add(activeKey);
    }
    seenIds.add(key);
    deduped.push(item);
  }

  const activeUnblocked = deduped.filter(x => x.isActive && !x.isDismissed && !x.hintType && !x.portHint && !isBlockedLog(x));
  const appEntries = deduped.filter(x => x.gameId === 'facebook_app');
  const webEntries = deduped.filter(x => x.gameId === 'facebook_web');
  const activeAppCount = activeUnblocked.filter(x => x.gameId === 'facebook_app').length;
  const activeWebCount = activeUnblocked.filter(x => x.gameId === 'facebook_web').length;
  const activeCount = activeUnblocked.length;

  const blockedLogs = deduped.filter(isBlockedLog);
  const blockedRuleRows = [];
  for (const rule of fbBlocks) {
    const hasLog = blockedLogs.some(
      x => (rule.ip === x.ip || rule.ip === '*') && (rule.gameId === x.gameId || rule.gameId === '*')
    );
    if (!hasLog && (!rule.controlStatus || rule.controlStatus === 'restore_pending')) {
      blockedRuleRows.push({
        id: `rule-${rule.id}`,
        timestamp: rule.createdAt || new Date().toISOString(),
        ip: rule.ip || '*',
        deviceName: rule.deviceName || rule.ip || 'Network Device',
        deviceType: rule.mac ? `MAC ${rule.mac}` : '',
        gameId: rule.gameId || 'facebook_app',
        gameName: rule.gameName || 'Restricted Facebook Access',
        connectedTo: 'Active Restriction Rule',
        matchedIndicator: rule.controlStatus === 'restore_pending' ? 'Restoration unverified' : rule.scope === 'device_wifi_cut' ? 'Device access block' : 'Router bandwidth limit',
        detectionMethod: 'Manual Restriction Rule',
        isActive: false,
        isBlocked: !rule.controlStatus || rule.controlStatus === 'active',
        _ruleRef: rule
      });
    }
  }
  const blockedTabEntries = [...blockedLogs, ...blockedRuleRows];
  const totalCount = fbSummary.totalCount ?? deduped.filter(item => !item.hintType && !item.portHint).length;
  const onlineCount = summary.onlineDevicesCount ?? (Array.isArray(data.onlineDevices) ? data.onlineDevices.length : 0);

  let topZone = fbSummary.topZone || '';
  if (!topZone || topZone === 'No traffic yet') {
    const zCounts = new Map();
    for (const item of deduped) {
      if (item.connectedTo) zCounts.set(item.connectedTo, (zCounts.get(item.connectedTo) || 0) + 1);
    }
    let bestZ = deduped.length ? 'Unknown AP' : 'No traffic yet';
    let bestN = 0;
    for (const [z, n] of zCounts.entries()) {
      if (n > bestN) {
        bestZ = z;
        bestN = n;
      }
    }
    topZone = bestZ;
  }

  const setTxt = (id, v) => {
    const el = document.getElementById(id);
    if (el) el.textContent = v;
  };

  setTxt('fbStatActive', activeCount);
  setTxt('fbStatSplit', activeCount > 0 ? `${activeAppCount} App · ${activeWebCount} Web` : `${appEntries.length} App · ${webEntries.length} Web`);
  setTxt('fbStatSplitSub', activeCount > 0 ? 'Currently active App vs Browser sessions' : 'Recorded App vs Browser detections');
  setTxt('fbStatTotal', totalCount);
  setTxt('fbStatTopZone', topZone);

  setTxt('fbTabActiveCount', activeCount);
  setTxt('fbTabAppCount', appEntries.length);
  setTxt('fbTabWebCount', webEntries.length);
  setTxt('fbTabBlockedCount', blockedTabEntries.length);
  setTxt('fbTabAllCount', deduped.length);

  const sideBadge = document.getElementById('sideBadgeFacebook');
  if (sideBadge) {
    sideBadge.textContent = activeCount > 0 ? `${activeCount} Live` : String(totalCount);
    sideBadge.className = `side-badge ${activeCount > 0 ? 'amber' : 'cyan'}`;
  }

  const headBadge = document.getElementById('facebookStatusBadge');
  if (headBadge) {
    headBadge.textContent = activeCount > 0 ? `${activeCount} Live Session${activeCount > 1 ? 's' : ''}` : 'No active sessions';
    headBadge.className = `status-pill ${activeCount > 0 ? 'warning' : 'online'}`;
  }

  setTxt(
    'facebookTerminalPromptText',
    activeCount > 0
      ? `${activeCount} live Facebook session(s) from ${new Set(activeUnblocked.map(item => item.ip).filter(Boolean)).size} observed client IP(s).`
      : 'Waiting for Facebook App or Facebook Website traffic (Messenger chat & calls excluded).'
  );

  renderNotificationControl('btnFacebookNotify', 'facebookNotifyStatus', 'Facebook');
  renderFacebookSensorBanner(data, onlineCount);
  renderDeviceVisibility('fb', activeUnblocked);
  renderFacebookBlocksPanel(fbBlocks);

  const matchesSearch = item => !facebookActivitySearch || [
    item.gameName, item.player, item.deviceName, item.ip,
    item.mac,
    item.vendor, item.connectedTo, item.zoneLabel, item.matchedIndicator, item.detectionMethod
  ].some(value => value && String(value).toLowerCase().includes(facebookActivitySearch));

  const liveFiltered = (
    facebookActivityFilter === 'app'
      ? activeUnblocked.filter(x => x.gameId === 'facebook_app')
      : facebookActivityFilter === 'web'
      ? activeUnblocked.filter(x => x.gameId === 'facebook_web')
      : activeUnblocked
  ).filter(matchesSearch);
  renderActiveFacebookLivePanel(liveFiltered);

  let filtered = deduped;
  if (facebookActivityFilter === 'active') {
    filtered = activeUnblocked;
  } else if (facebookActivityFilter === 'app') {
    filtered = appEntries;
  } else if (facebookActivityFilter === 'web') {
    filtered = webEntries;
  } else if (facebookActivityFilter === 'blocked') {
    filtered = blockedTabEntries;
  }
  if (facebookActivitySearch) {
    filtered = filtered.filter(matchesSearch);
  }

  const capped = facebookActivityFilter === 'active' ? filtered : filtered.slice(0, 80);
  const ordered = [...capped].sort((a, b) => {
    const ta = new Date(a.timestamp || 0).getTime() || 0;
    const tb = new Date(b.timestamp || 0).getTime() || 0;
    return tb - ta;
  });

  setTxt('facebookTerminalShowingCount', `${ordered.length} ${ordered.length === 1 ? 'entry' : 'entries'}`);

  const container = document.getElementById('facebookTerminalContainer');
  if (!container) return;
  ensureFacebookTerminalScrollListener(container);

  const ruleSig = fbBlocks.map(b => `${b.id}:${b.ip}:${b.gameId}:${b.controlStatus}:${b.expiresAt}`).join(',');
  const signature =
    `${facebookActivityFilter}|${facebookActivitySearch}|${ruleSig}|` +
    ordered
      .map(x => {
        const mac = x.mac || '';
        return `${x.id}:${x.isActive}:${x.isBlocked}:${x.isDismissed}:${x.matchedIndicator}:${x.detectionMethod}:${x.connectedTo}:${mac}`;
      })
      .join(',');
  if (signature === lastFacebookTerminalSignature) {
    for (const item of ordered) {
      if (!item.id) continue;
      const tsEl = container.querySelector(`[data-fb-row-ts="${CSS.escape(String(item.id))}"]`);
      if (tsEl) {
        const nextTs = formatTerminalTime(item.timestamp, 8);
        if (tsEl.textContent !== nextTs) tsEl.textContent = nextTs;
      }
    }
    return;
  }

  const prevScrollTop = container.scrollTop;
  lastFacebookTerminalSignature = signature;

  if (!ordered.length) {
    const filterTitle =
      facebookActivityFilter === 'blocked'
        ? 'No restricted Facebook devices'
        : facebookActivityFilter === 'app'
        ? 'No Facebook App activity detected yet'
        : facebookActivityFilter === 'web'
        ? 'No Facebook Website activity detected yet'
        : facebookActivityFilter === 'active'
        ? 'No active Facebook sessions right now'
        : 'No recorded Facebook activity yet';
    const subDesc = 'Messenger App & Messenger Website traffic are intentionally ignored.';
    container.innerHTML = `
      <div class="game-empty-state">
        <div class="game-empty-title">${esc(filterTitle)}</div>
        <div class="game-empty-sub">${esc(subDesc)}</div>
      </div>
    `;
    return;
  }

  container.innerHTML = ordered
    .map(item => {
      const activeRuleMatch = item._ruleRef || findRule(item);
      const pendingRestore = activeRuleMatch?.controlStatus === 'restore_pending';
      const isBlocked = !pendingRestore && Boolean(item.isBlocked || activeRuleMatch);
      const rowCls = isBlocked ? 'is-blocked' : item.isActive ? 'is-live' : '';
      const pillCls = isBlocked ? 'critical' : item.isActive || pendingRestore ? 'warning' : 'online';
      const sevLabel = pendingRestore ? 'Restore Pending' : isBlocked ? 'Restricted' : item.isActive ? gameSessionStatus(item) : item.isDismissed ? 'Dismissed' : 'Ended';
      const ts = formatTerminalTime(item.timestamp, 8);
      const mac = item.mac || '';
      const cleanDevType = item.deviceType && !item.deviceType.startsWith('MAC ') ? ` · ${item.deviceType}` : '';
      const actionsHtml = activeRuleMatch
        ? `<button type="button" class="btn btn-secondary btn-xs game-btn-restore" onclick="unblockGameRule(${inlineString(activeRuleMatch.id)})">Restore Access</button>`
        : item.isActive ? `${isMonitorOnlyDetection(item.gameId, item) ? (isVipProtectedItem(item) ? '<span class="status-pill online">VIP · Protected</span>' : '') : `<button type="button" class="btn btn-secondary btn-xs game-btn-danger" onclick="shutOffGameSession(${inlineString(
            item.id
          )}, ${inlineString(item.ip)}, ${inlineString(
            item.gameId
          )}, 'device_throttle')">Limit Bandwidth</button><button type="button" class="btn btn-secondary btn-xs game-btn-warn" onclick="shutOffGameSession(${inlineString(
            item.id
          )}, ${inlineString(item.ip)}, ${inlineString(
            item.gameId
          )}, 'device_wifi_cut')">Block Device Access</button>`}
          <button type="button" class="btn btn-secondary btn-xs" onclick="dismissGameSession(${inlineString(item.id)})">Dismiss</button>` : '';

      return `
        <div class="game-activity-row ${rowCls}">
          <div class="game-col-status">
            <span class="status-pill ${pillCls}">${esc(sevLabel)}</span>
            <span class="game-col-time" data-fb-row-ts="${esc(item.id || '')}">${esc(ts)}</span>
          </div>
          <div class="game-col-title">
            <div class="game-title-main" title="${esc(item.gameName)}">${esc(item.gameName)}</div>
            <div class="game-title-method">${esc(item.detectionMethod || 'Network Detection')}</div>
          </div>
          <div class="game-col-device">
            <div class="game-device-main">${esc(item.deviceName)}</div>
            <div class="game-device-sub"><span class="mono">${esc(item.ip)}</span>${mac ? ` · <span class="mono">${esc(mac)}</span>` : ''}${esc(cleanDevType)}</div>
            ${item.player ? `<div class="game-device-sub">Windows account ${esc(item.player)}</div>` : ''}
            <div class="game-device-sub">${esc(item.connectedTo || 'Connection unknown')} · Signal: <code>${esc(item.matchedIndicator || '—')}</code></div>
          </div>
          <div class="game-row-actions">${actionsHtml}</div>
        </div>
      `;
    })
    .join('');

  container.scrollTop = prevScrollTop;
}

async function runFacebookScan() {
  const btn = document.getElementById('btnScanFacebook');
  const banner = document.getElementById('facebookScanResultBanner');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Refreshing Devices...';
  }
  if (banner) {
    banner.style.display = 'block';
    banner.innerHTML = `<div class="game-scan-banner"><div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;"><span class="status-pill warning">Scanning LAN</span><span class="game-deck-meta">Refreshing LAN DHCP clients, router logs, and local signals for Facebook activity…</span></div></div>`;
  }
  try {
    const res = await apiJson('/api/gaming/scan', {
      method: 'POST',
      body: JSON.stringify({})
    });
    if (res && res.gameActivity) applyGameActivitySnapshot(res.gameActivity);
    const fbActive = Number(res?.gameActivity?.facebookSummary?.activeCount || 0);
    const devCnt = Number(res?.scannedDevices || 0);
    if (banner) {
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="game-scan-banner">
          <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap; flex:1;">
            <span class="status-pill ${fbActive > 0 ? 'warning' : 'online'}">${fbActive > 0 ? `${fbActive} Active Facebook Session(s)` : 'Refresh Complete'}</span>
            <span style="font-size:0.78rem; color:var(--text-muted);">Synced ${devCnt} LAN client(s) and router logs. Live DNS, TLS SNI &amp; QUIC DPI sensors continue watching in real time.</span>
          </div>
          <button type="button" class="btn btn-secondary btn-xs" onclick="document.getElementById('facebookScanResultBanner').style.display='none'">Dismiss</button>
        </div>
      `;
    }
    renderGamingSection();
    renderFacebookSection();
    await loadInitialState();
  } catch (err) {
    if (banner) {
      banner.style.display = 'block';
      banner.innerHTML = `<div class="game-scan-banner"><div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap; flex:1;"><span class="status-pill critical">Refresh Failed</span><span style="font-size:0.78rem; color:var(--text-muted);">${esc(err.message || 'Could not refresh Facebook activity.')}</span></div></div>`;
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Refresh Connected Devices';
    }
  }
}

async function refreshFacebookActivity() {
  const button = document.getElementById('btnRefreshFacebook') || document.getElementById('btnScanFacebook');
  const status = document.getElementById('facebookRefreshStatus');
  if (button) button.disabled = true;
  if (status) {
    status.hidden = false;
    status.textContent = 'Fetching the latest activity...';
  }
  const revision = gameActivityRevision;
  try {
    const activity = await apiJson('/api/gaming/activity');
    if (revision === gameActivityRevision) applyGameActivitySnapshot(activity);
    renderFacebookSection();
    if (status) status.textContent = 'Activity refreshed.';
  } catch (error) {
    if (status) status.textContent = `Refresh failed: ${error.message}`;
  } finally {
    if (button) button.disabled = false;
  }
}

async function clearFacebookActivity() {
  if (!window.confirm('Clear all recorded Facebook App & Website history? (Game history will not be affected.)')) return;
  try {
    const res = await apiJson('/api/gaming/clear', {
      method: 'POST',
      body: JSON.stringify({ scope: 'facebook' })
    });
    if (res.gameActivity) appState.gameActivity = res.gameActivity;
    lastFacebookTerminalSignature = '';
    renderFacebookSection();
    renderGamingSection();
    await loadInitialState();
  } catch (err) {
    alert(err.message);
  }
}
