/**
 * Vertex Sentry — pulse-hud.js
 * Live summary strip shown under the header on every page, a DNS-sensor outage warning,
 * and Wall mode (full-screen NOC display). Reads shared appState only; it never calls the API.
 */

(function () {
  const REFRESH_MS = 2000;
  let lastMarkup = '';

  // Game/Facebook pages de-duplicate their live sessions; reuse their sidebar counts so all views agree.
  function liveCountFromBadge(id) {
    const text = document.getElementById(id)?.textContent || '';
    const match = /^(\d+)\s+Live$/i.exec(text.trim());
    return match ? Number(match[1]) : 0;
  }

  function chip({nav, label, value, tone, live, title}) {
    return `<button type="button" class="pulse-chip" data-tone="${tone}" data-live="${live ? 'true' : 'false'}"
      onclick="navigateSidebar('${nav}')" title="${esc(title || label)}">
      <span class="pulse-led" aria-hidden="true"></span><span>${esc(label)}</span><strong>${esc(value)}</strong>
    </button>`;
  }

  function dnsState(sensor) {
    if (!sensor || typeof sensor !== 'object' || !('sensorOnline' in sensor)) return null;
    const host = sensor.dnsHost || 'this PC';
    if (sensor.dnsForwardingEnabled && !sensor.sensorOnline) {
      return {tone: 'red', value: 'Offline', live: false, outage: true, host};
    }
    if (!sensor.dnsForwardingEnabled) {
      return {tone: 'muted', value: sensor.sensorOnline ? 'Capture only' : 'Off', live: false, outage: false, host};
    }
    const clients = Number(sensor.dnsClientsCount || 0);
    return {tone: 'green', value: `${clients} client${clients === 1 ? '' : 's'}`, live: true, outage: false, host};
  }

  function renderPulseHud() {
    const hud = document.getElementById('pulseHud');
    const banner = document.getElementById('pulseAlert');
    if (!hud || typeof appState === 'undefined') return;

    // Count from the same merged device list as the Devices page and Overview cards, so the numbers agree.
    let known = 0;
    let online = 0;
    if (typeof buildUnifiedDeviceRows === 'function') {
      const rows = buildUnifiedDeviceRows().filter(row => !row.archived);
      known = rows.length;
      online = rows.filter(row => row.online).length;
    } else {
      const inventory = Array.isArray(appState.networkInventory) ? appState.networkInventory : [];
      const active = inventory.filter(row => row && !row.archived);
      known = active.length;
      online = active.filter(row => row.isOnline).length;
    }
    const games = liveCountFromBadge('sideBadgeGaming');
    const facebook = liveCountFromBadge('sideBadgeFacebook');
    const alerts = (appState.activeAlerts || []).length;
    const isp = appState.isp || {};
    const latency = Number.isFinite(isp.tier1LatencyMs) ? `${Math.round(isp.tier1LatencyMs)} ms` : '—';
    const ispTone = {EXCELLENT: 'green', GOOD: 'green', DEGRADED: 'amber', OUTAGE: 'red'}[isp.overallHealth] || 'muted';
    const dns = dnsState(appState.gameActivity?.sensorStatus);
    const routerAuthError = appState.router && !appState.router.authenticated ? appState.router.authError || '' : '';

    const chips = [
      chip({nav: 'devices', label: 'Online', value: known ? `${online} / ${known}` : online, tone: 'cyan', live: online > 0,
        title: `${online} devices online now, out of ${known} known (archived devices not counted)`}),
      chip({nav: 'gaming', label: 'Games', value: games, tone: games ? 'amber' : 'muted', live: games > 0,
        title: 'Live game detections'}),
      chip({nav: 'facebook', label: 'Facebook', value: facebook, tone: facebook ? 'violet' : 'muted', live: facebook > 0,
        title: 'Live Facebook App and Website sessions'}),
      dns ? chip({nav: 'gaming', label: 'DNS sensor', value: dns.value, tone: dns.tone, live: dns.live,
        title: `DNS sensor on ${dns.host}`}) : '',
      chip({nav: 'internet', label: 'Internet', value: latency, tone: ispTone, live: ispTone === 'green',
        title: 'Latency to external DNS servers'}),
      chip({nav: 'alerts', label: 'Alerts', value: alerts, tone: alerts ? 'red' : 'green', live: alerts > 0,
        title: 'Active alerts'}),
      routerAuthError ? chip({nav: 'internet', label: 'Router login', value: 'Failed', tone: 'red', live: false,
        title: `${routerAuthError} Device names and Wi-Fi zones need the router login.`}) : '',
    ].join('');

    if (chips !== lastMarkup) {
      hud.innerHTML = chips;
      lastMarkup = chips;
    }
    hud.hidden = false;

    if (banner) {
      const outage = Boolean(dns && dns.outage);
      if (outage) {
        const text = document.getElementById('pulseAlertText');
        if (text) {
          text.innerHTML = `<strong>DNS sensor is not responding.</strong> Devices that use ${esc(dns.host)} as their DNS server may lose internet access. Restart Vertex Sentry, or set the router's DNS back to 1.1.1.1 / 8.8.8.8.`;
        }
      }
      banner.hidden = !outage;
    }
  }

  function setWallMode(on) {
    document.body.classList.toggle('wall-mode', on);
    const btn = document.getElementById('btnWallMode');
    if (btn) btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    try {
      if (on && !document.fullscreenElement && document.documentElement.requestFullscreen) {
        document.documentElement.requestFullscreen().catch(() => {});
      } else if (!on && document.fullscreenElement && document.exitFullscreen) {
        document.exitFullscreen().catch(() => {});
      }
    } catch (_) {
      /* Full screen is optional; the layout change still applies. */
    }
    if (typeof renderPingChartCanvas === 'function') setTimeout(() => renderPingChartCanvas(), 120);
  }

  window.toggleWallMode = function () {
    setWallMode(!document.body.classList.contains('wall-mode'));
  };

  document.addEventListener('fullscreenchange', () => {
    if (!document.fullscreenElement && document.body.classList.contains('wall-mode')) setWallMode(false);
  });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && document.body.classList.contains('wall-mode')) setWallMode(false);
  });

  // Rebuild the sidebar logo as a solid 3D badge: front and back faces with a seamless rim of
  // thin logo-shaped slices (cut from the logo's own alpha) between them, so it has real thickness.
  function buildThickLogo() {
    const logo = document.querySelector('.side .brand > img');
    if (!logo) return;
    const src = logo.currentSrc || logo.src;
    const DEPTH_PX = 5;
    const RIM_SLICES = 16;
    const half = DEPTH_PX / 2;

    const holder = document.createElement('span');
    holder.className = 'brand-logo-3d';
    holder.setAttribute('aria-hidden', 'true');
    holder.style.setProperty('--logo-src', `url("${src}")`);
    holder.style.setProperty('--logo-depth', `${DEPTH_PX}px`);
    const spin = document.createElement('span');
    spin.className = 'brand-logo-spin';

    const spine = document.createElement('span');
    spine.className = 'logo-spine';
    spin.appendChild(spine);

    for (let i = 0; i < RIM_SLICES; i += 1) {
      const slice = document.createElement('span');
      const z = -half + (DEPTH_PX * (i + 0.5)) / RIM_SLICES;
      slice.className = i === 0 || i === RIM_SLICES - 1 ? 'logo-rim logo-rim-edge' : 'logo-rim';
      slice.style.transform = `translateZ(${z.toFixed(3)}px)`;
      spin.appendChild(slice);
    }

    const face = (cls, transform) => {
      const img = document.createElement('img');
      img.src = src;
      img.alt = '';
      img.draggable = false;
      img.className = cls;
      img.style.transform = transform;
      return img;
    };
    spin.appendChild(face('logo-face', `translateZ(${half}px)`));
    // The back face is turned around so it reads correctly from behind instead of mirrored.
    spin.appendChild(face('logo-face', `rotateY(180deg) translateZ(${half}px)`));

    holder.appendChild(spin);
    logo.replaceWith(holder);
  }

  window.renderPulseHud = renderPulseHud;
  // This script loads at the end of <body>, so the logo already exists: build it right away.
  buildThickLogo();
  document.addEventListener('DOMContentLoaded', () => {
    renderPulseHud();
    // Skip the work while the tab is in the background; refresh as soon as it is shown again.
    setInterval(() => { if (!document.hidden) renderPulseHud(); }, REFRESH_MS);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) renderPulseHud(); });
  });
})();
