/* Daily activity report for the Game and Facebook detectors.
 *
 * Mounts into every `[data-daily-kind]` element ("games" or "facebook"). Each panel lets staff
 * pick a calendar day (server local time) and shows that day's totals, an hourly strip, the top
 * devices, the top games or Facebook surfaces, and the session list, with a CSV export.
 * Data comes from GET /api/gaming/daily?kind=…&day=YYYY-MM-DD.
 */
(function () {
  'use strict';

  const REFRESH_MS = 60000;
  const SESSION_PAGE = 100;
  const LABELS = {
    games: { noun: 'game', items: 'Top games', empty: 'No game activity was detected on this day.' },
    facebook: { noun: 'Facebook', items: 'App vs website', empty: 'No Facebook activity was detected on this day.' }
  };

  const pad = n => String(n).padStart(2, '0');
  const localIso = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const parseDay = s => {
    const [y, m, d] = String(s).split('-').map(Number);
    return new Date(y, m - 1, d);
  };
  const shiftDay = (s, delta) => {
    const d = parseDay(s);
    d.setDate(d.getDate() + delta);
    return localIso(d);
  };

  function fmtDuration(sec, known = true) {
    if (!known) return '—';
    sec = Math.max(0, Math.round(sec || 0));
    if (sec < 60) return sec > 0 ? '<1 min' : '0 min';
    const h = Math.floor(sec / 3600);
    const m = Math.round((sec % 3600) / 60);
    return h ? `${h} h ${pad(m)} min` : `${m} min`;
  }

  function fmtClock(iso) {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function fmtDayLabel(day, isToday) {
    const d = parseDay(day);
    const label = d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' });
    return isToday ? `Today · ${label}` : label;
  }

  function shortDay(day) {
    return parseDay(day).toLocaleDateString([], { month: 'short', day: 'numeric' });
  }

  class DailyReport {
    constructor(root) {
      this.root = root;
      this.kind = root.dataset.dailyKind === 'facebook' ? 'facebook' : 'games';
      this.labels = LABELS[this.kind];
      this.day = localIso(new Date());
      this.data = null;
      this.deviceFilter = '';
      this.search = '';
      this.shown = SESSION_PAGE;
      this.loading = false;
      this.visible = false;
      this.timer = null;
      this.uid = `daily-${this.kind}`;
      this.renderShell();
      this.observe();
    }

    renderShell() {
      const id = this.uid;
      this.root.classList.add('daily-report');
      this.root.innerHTML = `
        <div class="daily-head">
          <div class="daily-title">
            <h3 id="${id}-title">Daily report</h3>
            <span class="daily-day" id="${id}-label" aria-live="polite"></span>
          </div>
          <div class="daily-nav" role="group" aria-labelledby="${id}-title">
            <button type="button" class="btn btn-secondary daily-step" data-act="prev" aria-label="Previous day">‹</button>
            <label class="sr-only" for="${id}-date">Day</label>
            <input type="date" class="daily-date" id="${id}-date">
            <button type="button" class="btn btn-secondary daily-step" data-act="next" aria-label="Next day">›</button>
            <button type="button" class="btn btn-secondary" data-act="today">Today</button>
            <a class="btn btn-secondary" data-act="export" href="#" download>Export CSV</a>
          </div>
        </div>
        <div class="daily-chips" id="${id}-chips" aria-label="Days with activity"></div>
        <div class="daily-kpis" id="${id}-kpis"></div>
        <p class="daily-note" id="${id}-note" hidden></p>
        <div class="daily-hours" id="${id}-hours" aria-hidden="true"></div>
        <div class="daily-grid">
          <div class="daily-panel">
            <h4>Top devices</h4>
            <ol class="daily-board" id="${id}-board"></ol>
          </div>
          <div class="daily-panel">
            <h4>${this.labels.items}</h4>
            <ul class="daily-items" id="${id}-items"></ul>
          </div>
        </div>
        <div class="daily-panel daily-sessions-panel">
          <div class="daily-sessions-head">
            <h4 id="${id}-sess-title">Sessions</h4>
            <span class="daily-filter-chip" id="${id}-filter" hidden></span>
            <label class="sr-only" for="${id}-search">Search sessions</label>
            <input type="search" class="daily-search" id="${id}-search" placeholder="Search device, IP, ${this.labels.noun}…">
          </div>
          <div class="table-wrap">
            <table class="daily-table" aria-labelledby="${id}-sess-title">
              <thead><tr><th scope="col">Start</th><th scope="col">Last seen</th><th scope="col">Time</th><th scope="col">Device</th><th scope="col">${this.kind === 'facebook' ? 'Surface' : 'Game'}</th><th scope="col">Access point</th><th scope="col">Status</th></tr></thead>
              <tbody id="${id}-rows"></tbody>
            </table>
          </div>
          <button type="button" class="btn btn-secondary daily-more" id="${id}-more" hidden>Show more</button>
        </div>`;

      this.$ = sel => this.root.querySelector(sel);
      const date = this.$(`#${id}-date`);
      date.max = localIso(new Date());
      date.addEventListener('change', () => date.value && this.go(date.value));
      this.root.addEventListener('click', ev => this.onClick(ev));
      this.$(`#${id}-search`).addEventListener('input', ev => {
        this.search = ev.target.value.trim().toLowerCase();
        this.shown = SESSION_PAGE;
        this.renderSessions();
      });
    }

    observe() {
      const io = new IntersectionObserver(entries => {
        const nowVisible = entries.some(e => e.isIntersecting);
        if (nowVisible && !this.visible) this.load();
        this.visible = nowVisible;
      });
      io.observe(this.root);
      this.timer = setInterval(() => {
        if (this.visible && this.data?.isToday && !document.hidden) this.load(true);
      }, REFRESH_MS);
    }

    onClick(ev) {
      const btn = ev.target.closest('[data-act]');
      if (!btn || !this.root.contains(btn)) return;
      const act = btn.dataset.act;
      if (act === 'export') return; // plain download link
      ev.preventDefault();
      if (act === 'prev') this.go(shiftDay(this.day, -1));
      else if (act === 'next') this.go(shiftDay(this.day, 1));
      else if (act === 'today') this.go(localIso(new Date()));
      else if (act === 'day') this.go(btn.dataset.day);
      else if (act === 'device') this.setDeviceFilter(btn.dataset.key === this.deviceFilter ? '' : btn.dataset.key);
      else if (act === 'clear-device') this.setDeviceFilter('');
      else if (act === 'more') {
        this.shown += SESSION_PAGE;
        this.renderSessions();
      }
    }

    go(day) {
      const today = localIso(new Date());
      if (!day || day > today) day = today;
      if (day === this.day && this.data) return;
      this.day = day;
      this.deviceFilter = '';
      this.shown = SESSION_PAGE;
      this.load();
    }

    setDeviceFilter(key) {
      this.deviceFilter = key;
      this.shown = SESSION_PAGE;
      this.renderBoard();
      this.renderSessions();
    }

    async load(quiet = false) {
      if (this.loading) return;
      this.loading = true;
      const requested = this.day;
      if (!quiet) this.root.setAttribute('aria-busy', 'true');
      try {
        const qs = `kind=${this.kind}&day=${encodeURIComponent(requested)}`;
        const data = await apiJson(`/api/gaming/daily?${qs}`);
        if (requested !== this.day) return; // user moved on while loading
        this.data = data;
        this.day = data.day;
        this.render();
      } catch (err) {
        this.$(`#${this.uid}-kpis`).innerHTML = `<p class="daily-error">Could not load the report: ${esc(err.message)}</p>`;
      } finally {
        this.loading = false;
        this.root.removeAttribute('aria-busy');
        if (requested !== this.day) this.load();
      }
    }

    render() {
      const d = this.data;
      const id = this.uid;
      const today = localIso(new Date());
      this.$(`#${id}-label`).textContent = fmtDayLabel(d.day, d.isToday);
      const date = this.$(`#${id}-date`);
      date.value = d.day;
      date.max = today;
      this.$('[data-act="next"]').disabled = d.day >= today;
      this.$('[data-act="today"]').disabled = d.isToday;
      this.$('[data-act="export"]').href = `/api/gaming/daily/export?kind=${this.kind}&day=${d.day}`;

      const chips = (d.availableDays || []).slice(0, 8);
      this.$(`#${id}-chips`).innerHTML = chips
        .map(day => `<button type="button" class="daily-chip${day === d.day ? ' active' : ''}" data-act="day" data-day="${esc(day)}" aria-pressed="${day === d.day}">${esc(day === today ? 'Today' : shortDay(day))}</button>`)
        .join('');

      const s = d.summary || {};
      const timeKnown = s.unknownDurations < s.sessions;
      const kpi = (label, value, tone = '') =>
        `<div class="daily-kpi"><span class="daily-kpi-label">${label}</span><strong class="daily-kpi-value ${tone}">${value}</strong></div>`;
      this.$(`#${id}-kpis`).innerHTML = [
        kpi('Sessions', s.sessions ?? 0),
        kpi('Devices', s.devices ?? 0),
        kpi('Time spent', timeKnown || !s.sessions ? fmtDuration(s.seconds) : '—', 'cyan'),
        d.isToday ? kpi('Live now', s.activeNow ?? 0, s.activeNow ? 'amber' : '') : kpi('Blocked', s.blocked ?? 0, s.blocked ? 'red' : '')
      ].join('');

      const note = this.$(`#${id}-note`);
      if (s.unknownDurations > 0) {
        note.hidden = false;
        note.textContent = s.unknownDurations === s.sessions
          ? 'Time spent is not available for this day: these sessions were logged before time tracking was added. Session counts are accurate.'
          : `${s.unknownDurations} of ${s.sessions} sessions were logged before time tracking was added, so their time is not counted.`;
      } else {
        note.hidden = true;
      }

      this.renderHours();
      this.renderBoard();
      this.renderItems();
      this.renderSessions();
    }

    renderHours() {
      const d = this.data;
      const s = d.summary || {};
      const useMinutes = s.unknownDurations < s.sessions && s.seconds > 0;
      const values = useMinutes ? d.hourlyMinutes : d.hourlySessions;
      const max = Math.max(1, ...values);
      const unit = useMinutes ? 'min' : 'sessions';
      const nowHour = d.isToday ? new Date().getHours() : 24;
      this.$(`#${this.uid}-hours`).innerHTML = s.sessions
        ? `<div class="daily-hours-bars">${values
            .map((v, h) => `<span class="daily-hour${h > nowHour ? ' future' : ''}" style="--h:${(v / max).toFixed(3)}" title="${pad(h)}:00 · ${v} ${unit}"></span>`)
            .join('')}</div><div class="daily-hours-axis"><span>00</span><span>06</span><span>12</span><span>18</span><span>24</span></div><div class="daily-hours-caption">${useMinutes ? 'Minutes of activity per hour' : 'Sessions started per hour'}</div>`
        : '';
    }

    renderBoard() {
      const board = this.data?.leaderboard || [];
      const el = this.$(`#${this.uid}-board`);
      if (!board.length) {
        el.innerHTML = `<li class="daily-empty">${esc(this.labels.empty)}</li>`;
        return;
      }
      const max = Math.max(1, ...board.map(x => x.seconds || x.sessions));
      el.innerHTML = board.slice(0, 10).map((dev, i) => {
        const metric = dev.seconds || dev.sessions;
        const active = dev.deviceKey === this.deviceFilter;
        return `<li>
          <button type="button" class="daily-board-row${active ? ' active' : ''}" data-act="device" data-key="${esc(dev.deviceKey)}" aria-pressed="${active}" title="Show only this device's sessions">
            <span class="daily-rank">${i + 1}</span>
            <span class="daily-dev">
              <span class="daily-dev-name">${dev.isActive && this.data.isToday ? '<span class="nav-led green" aria-label="live"></span>' : ''}${esc(dev.deviceName)}</span>
              <span class="daily-dev-meta">${esc(dev.ip || '')}${dev.topItems?.length ? ' · ' + esc(dev.topItems.join(', ')) : ''}</span>
              <span class="daily-meter" style="--w:${(metric / max).toFixed(3)}"></span>
            </span>
            <span class="daily-dev-stat"><strong>${dev.seconds ? fmtDuration(dev.seconds) : dev.sessions}</strong><small>${dev.seconds ? `${dev.sessions} session${dev.sessions === 1 ? '' : 's'}` : `session${dev.sessions === 1 ? '' : 's'}`}</small></span>
          </button>
        </li>`;
      }).join('');
    }

    renderItems() {
      const items = this.data?.topItems || [];
      const el = this.$(`#${this.uid}-items`);
      if (!items.length) {
        el.innerHTML = '<li class="daily-empty">Nothing to show.</li>';
        return;
      }
      const total = items.reduce((a, x) => a + (x.seconds || x.sessions), 0) || 1;
      el.innerHTML = items.map(x => {
        const share = (x.seconds || x.sessions) / total;
        return `<li>
          <span class="daily-item-name"><span aria-hidden="true">${esc(x.gameIcon || '')}</span> ${esc(x.gameName)}</span>
          <span class="daily-item-stat">${x.seconds ? fmtDuration(x.seconds) + ' · ' : ''}${x.sessions} session${x.sessions === 1 ? '' : 's'} · ${x.devices} device${x.devices === 1 ? '' : 's'}</span>
          <span class="daily-meter" style="--w:${share.toFixed(3)}"></span>
        </li>`;
      }).join('');
    }

    renderSessions() {
      const id = this.uid;
      const all = this.data?.sessions || [];
      const q = this.search;
      const rows = all.filter(x =>
        (!this.deviceFilter || x.deviceKey === this.deviceFilter) &&
        (!q || [x.deviceName, x.ip, x.mac, x.player, x.gameName, x.connectedTo].some(v => String(v || '').toLowerCase().includes(q)))
      );
      const chip = this.$(`#${id}-filter`);
      if (this.deviceFilter) {
        const dev = (this.data.leaderboard || []).find(x => x.deviceKey === this.deviceFilter);
        chip.hidden = false;
        chip.innerHTML = `${esc(dev?.deviceName || 'Device')} <button type="button" data-act="clear-device" aria-label="Show all devices">×</button>`;
      } else {
        chip.hidden = true;
      }
      this.$(`#${id}-sess-title`).textContent = `Sessions (${rows.length})`;
      const status = x => x.isBlocked
        ? '<span class="status-pill offline">Blocked</span>'
        : x.isActive ? '<span class="status-pill warning">Live</span>' : '<span class="status-pill online">Ended</span>';
      this.$(`#${id}-rows`).innerHTML = rows.length
        ? rows.slice(0, this.shown).map(x => `<tr>
            <td class="mono">${x.durationKnown ? fmtClock(x.startedAt) : '—'}</td>
            <td class="mono">${fmtClock(x.lastSeen)}</td>
            <td class="mono">${fmtDuration(x.seconds, x.durationKnown)}</td>
            <td><div class="daily-cell-name">${esc(x.deviceName)}</div><div class="daily-cell-meta">${esc(x.ip)}${x.player ? ' · ' + esc(x.player) : ''}</div></td>
            <td>${esc(x.gameIcon || '')} ${esc(x.gameName)}</td>
            <td>${esc(x.connectedTo || 'Unknown AP')}</td>
            <td>${status(x)}</td>
          </tr>`).join('')
        : `<tr><td colspan="7" class="daily-empty">${all.length ? 'No sessions match the filter.' : esc(this.labels.empty)}</td></tr>`;
      const more = this.$(`#${id}-more`);
      more.hidden = rows.length <= this.shown;
      more.dataset.act = 'more';
      more.textContent = `Show more (${rows.length - Math.min(rows.length, this.shown)} left)`;
    }
  }

  function mountAll() {
    document.querySelectorAll('[data-daily-kind]').forEach(el => {
      if (!el.__dailyReport) el.__dailyReport = new DailyReport(el);
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mountAll);
  else mountAll();
})();
