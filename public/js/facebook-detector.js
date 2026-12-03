// Pulse Network Monitor — Dedicated Facebook App & Website Detector (Messenger Excluded)

let facebookActivityFilter = 'active';
let facebookActivitySearch = '';
let facebookTerminalUserScrolledUp = false;
let lastFacebookTerminalSignature = '';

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

function updateFacebookNotifyButton() {
  const btn = document.getElementById('btnFacebookNotify');
  const status = document.getElementById('facebookNotifyStatus');
  if (!btn || !status) return;
  const permission = gameDesktopAlertPermission();
  const help = {
    insecure: 'Open Vertex Sentry on localhost or through HTTPS for desktop alerts.',
    unsupported: 'This browser does not support desktop alerts here. In-app alerts are available.',
    denied: 'Allow Notifications in this site’s browser settings to receive Facebook alerts.',
  };
  btn.disabled = gameNotificationBusy || permission === 'granted' || Boolean(help[permission]);
  btn.textContent = gameNotificationBusy ? 'Requesting permission…'
    : permission === 'granted' ? 'Desktop alerts enabled'
    : permission === 'denied' ? 'Desktop alerts blocked'
    : help[permission] ? 'Desktop alerts unavailable' : 'Enable desktop alerts';
  const message = help[permission] || gameNotificationMessage;
  if (status.textContent !== message) status.textContent = message;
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
  const hostIp = s.dnsHost || (data.summary && data.summary.hostDnsServerIp) || '192.168.0.224';
  const dnsPort = s.dnsPort || 53;
  const qTotal = Number(s.dnsQueriesTotal || 0);
  const cCount = Number(s.dnsClientsCount || 0);
  const localActive = ws.activeInterfaceCount == null ? Boolean(ws.active && !ws.tzspActive) : ws.activeInterfaceCount > 0;
  const talkers = Array.isArray(ws.topTalkers) ? ws.topTalkers : [];
  const wsHits = Array.isArray(ws.recentHits) ? ws.recentHits : [];
  const otherMirrorClients = wsHits.filter(h => h && h.ip && h.ip !== hostIp).length
    || talkers.filter(t => t && t.ip && t.ip !== hostIp && !t.ip.endsWith('.1') && !t.ip.endsWith('.254') && Number(t.kbps || 0) >= 15).length;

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

  if (!s.sensorOnline) {
    if (bar) bar.classList.add('warn');
    badge.className = 'status-pill warning';
    badge.textContent = `Sensor Standby · ${onlineCount} Devices`;
    line.textContent = 'Host DNS/DPI sensor offline. Start server.py or host_game_sensor.py for live Facebook detection.';
    if (setupBtn) setupBtn.style.display = 'none';
    return;
  }

  if (cCount > 0 || s.dnsInterceptReady) {
    if (bar) bar.classList.remove('warn');
    badge.className = 'status-pill online';
    badge.textContent = `All-LAN Live · ${cCount} Wi-Fi/LAN Clients`;
    line.innerHTML = `DNS <code>${esc(hostIp)}:${dnsPort}</code> (${qTotal.toLocaleString()} queries) + QUIC HTTP/3 &amp; TLS 1.3 SNI active across ${onlineCount} LAN devices.`;
    if (setupBtn) setupBtn.style.display = 'none';
  } else if (otherMirrorClients >= 3) {
    if (bar) bar.classList.remove('warn');
    badge.className = 'status-pill online';
    badge.textContent = `Switch Mirror Live · ${otherMirrorClients} LAN Flows`;
    line.innerHTML = `Passive Port-Mirror QUIC HTTP/3 + TLS 1.3 SNI + DNS Wire active across ${onlineCount} LAN devices (zero DNS changes needed).`;
    if (setupBtn) setupBtn.style.display = 'none';
  } else {
    if (bar) bar.classList.add('warn');
    badge.className = 'status-pill warning';
    badge.textContent = 'Host PC Live · Waiting for LAN Phones';
    line.innerHTML = `<strong style="color:var(--accent-amber);">This PC (<code>${esc(hostIp)}</code>) is live, but router DHCP DNS is currently bypassing <code>${esc(hostIp)}</code> and no Switch Port-Mirror cable is active.</strong>`;
    if (hintLine) {
      hintLine.innerHTML = `To detect <strong>all Wi-Fi phones &amp; laptops</strong> today: either set Router DHCP <strong>Primary DNS = <code>${esc(hostIp)}</code></strong> &amp; <strong>Secondary DNS = <code>8.8.8.8</code></strong> (TCP :53 Messenger-photo fix is active!), <em>or</em> plug your TP-Link Smart Switch Mirrored Port into this PC’s Ethernet port.`;
    }
    if (setupBtn) setupBtn.style.display = s.dnsForwardingEnabled ? 'inline-flex' : 'none';
  }
}

function renderActiveFacebookLivePanel(activeLogs) {
  const panel = document.getElementById('activeFacebookLivePanel');
  if (!panel) return;
  if (deferDashboardControlRender(panel, () => renderActiveFacebookLivePanel(activeLogs))) return;
  if (!Array.isArray(activeLogs) || !activeLogs.length) {
    panel.style.display = 'none';
    panel.innerHTML = '';
    return;
  }
  panel.style.display = 'block';
  panel.innerHTML = `
    <div class="game-section-panel amber">
      <div class="game-panel-head">
        <span class="game-panel-title">Active Facebook Sessions (${activeLogs.length})</span>
      </div>
      <div class="game-panel-rows">
        ${activeLogs
          .map(
            item => `
          <div class="game-panel-row">
            <div class="game-row-info">
              <div class="game-row-title">
                <span>${esc(item.gameIcon || '📘')} ${esc(item.gameName)}</span>
                <span class="status-pill warning">${esc(gameSessionStatus(item))}</span>
              </div>
              <div class="game-row-sub">
                <strong>${esc(item.deviceName)}</strong> (<span class="mono">${esc(item.ip)}</span>${item.deviceType ? ` · ${esc(item.deviceType)}` : ''}) · Via <strong>${esc(item.connectedTo || 'Connection unknown')}</strong>
              </div>
              ${item.player ? `<div class="game-row-sub">Windows account <strong>${esc(item.player)}</strong></div>` : ''}
              <div class="game-row-indicator">
                Signal: <span class="mono">${esc(item.matchedIndicator || '—')}</span> · ${esc(item.detectionMethod || 'Network Detection')} · Last active: <strong>${esc(formatGameTerminalTime(item.timestamp))}</strong>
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
        `
          )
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
    panel.style.display = 'none';
    panel.innerHTML = '';
    return;
  }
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
  const fbBlocks = (data.blocks || []).filter(b => b && isFacebookDetection(b.gameId));
  const summary = data.summary || {};
  const fbSummary = data.facebookSummary || {};

  const findRule = item =>
    isMonitorOnlyDetection(item.gameId, item) ? null : fbBlocks.find(
      b => !b.controlStatus && (b.ip === item.ip || b.ip === '*') && (b.gameId === item.gameId || b.gameId === '*')
    ) || null;
  const isBlockedLog = item => Boolean(item.isBlocked || findRule(item));

  const seenIds = new Set();
  const deduped = [];
  for (const item of rawLogs) {
    const key = item.id || `${item.ip}:${item.gameId}:${item.timestamp}`;
    if (seenIds.has(key)) continue;
    seenIds.add(key);
    deduped.push(item);
  }

  const activeUnblocked = deduped.filter(x => x.isActive && !isBlockedLog(x));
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
    if (rule.controlStatus || !hasLog) {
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
    let bestZ = 'No traffic yet';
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
      ? `${activeCount} live Facebook session(s) across ${onlineCount} visible LAN devices (Messenger excluded).`
      : 'Waiting for Facebook App or Facebook Website traffic (Messenger chat & calls excluded).'
  );

  updateFacebookNotifyButton();
  renderFacebookSensorBanner(data, onlineCount);
  renderFacebookBlocksPanel(fbBlocks);

  const matchesSearch = item => !facebookActivitySearch || [
    item.gameName, item.player, item.deviceName, item.ip, item.mac, item.vendor,
    item.connectedTo, item.zoneLabel, item.matchedIndicator, item.detectionMethod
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
    `${facebookActivityFilter}|${facebookActivitySearch}|${onlineCount}|${ruleSig}|` +
    ordered.map(x => `${x.id}:${x.timestamp}:${x.isActive}:${x.isBlocked}:${x.isDismissed}`).join(',');
  if (signature === lastFacebookTerminalSignature) return;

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
      const ts = formatGameTerminalTime(item.timestamp);
      const devType = item.deviceType ? ` · ${item.deviceType}` : '';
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
            <span class="game-col-time">${esc(ts)}</span>
          </div>
          <div class="game-col-title">
            <div class="game-title-main" title="${esc(item.gameName)}">${esc(item.gameIcon || '📘')} ${esc(item.gameName)}</div>
            <div class="game-title-method">${esc(item.detectionMethod || 'Network Detection')}</div>
          </div>
          <div class="game-col-device">
            <div class="game-device-main">${esc(item.deviceName)} <span class="mono" style="font-weight:500;">(${esc(item.ip)}${esc(devType)})</span></div>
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
    banner.innerHTML = `<div class="game-scan-banner"><div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;"><span class="status-pill warning">Scanning LAN</span><span class="game-deck-meta">Refreshing LAN DHCP clients, router logs, and local process signals for Facebook activity…</span></div></div>`;
  }
  try {
    const res = await apiJson('/api/gaming/scan', {
      method: 'POST',
      body: JSON.stringify({})
    });
    applyGameActivitySnapshot(res.gameActivity);
    const fbActive = Number(res.gameActivity?.facebookSummary?.activeCount || 0);
    const devCnt = Number(res.scannedDevices || 0);
    if (banner) {
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="game-scan-banner">
          <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap; flex:1;">
            <span class="status-pill ${fbActive > 0 ? 'warning' : 'online'}">${fbActive > 0 ? `${fbActive} Active Facebook Session(s)` : 'Refresh Complete'}</span>
            <span style="font-size:0.78rem; color:var(--text-muted);">Synced ${devCnt} LAN client(s) and router logs. Live DNS &amp; TLS SNI sensors continue watching in real time.</span>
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
      banner.innerHTML = `<div class="game-scan-banner"><div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap; flex:1;"><span class="status-pill critical">Server Reconnecting</span><span style="font-size:0.78rem; color:var(--text-muted);">Vertex Sentry server was restarting (${esc(err.message || 'connection retry')}). Try again in a moment.</span></div></div>`;
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Refresh Connected Devices';
    }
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

window.addEventListener('focus', updateFacebookNotifyButton);

