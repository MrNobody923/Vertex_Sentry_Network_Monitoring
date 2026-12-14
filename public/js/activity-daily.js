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
  const SESSION_PAGE = 25;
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

  // `occurred`: the span holds at least one detection, so a zero-length span still reads "<1 min".
  function fmtDuration(sec, known = true, occurred = false) {
    if (!known) return '—';
    sec = Math.max(0, Math.round(sec || 0));
    if (sec < 60) return sec > 0 || occurred ? '<1 min' : '0 min';
    // Round to whole minutes first, so 10 h 59.7 min reads "11 h 00 min", not "10 h 60 min".
    const total = Math.round(sec / 60);
    const h = Math.floor(total / 60);
    const m = total % 60;
    return h ? `${h} h ${pad(m)} min` : `${m} min`;
  }

  function fmtClock(iso) {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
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
      this.sort = { key: 'start', dir: 'desc' };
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
            <input type="date" class="daily-date" id="${id}-date" value="${this.day}">
            <button type="button" class="btn btn-secondary daily-step" data-act="next" aria-label="Next day">›</button>
            <button type="button" class="btn btn-secondary" data-act="today">Today</button>
            <a class="btn btn-secondary" data-act="export" href="#" download>Export CSV</a>
          </div>
        </div>
        <div class="daily-chips" id="${id}-chips" aria-label="Days with activity"></div>
        <div class="daily-kpis" id="${id}-kpis">${['Sessions', 'Devices', 'Time spent', 'Live now']
          .map(l => `<div class="daily-kpi is-loading"><span class="daily-kpi-label">${l}</span><strong class="daily-kpi-value">…</strong></div>`)
          .join('')}</div>
        <p class="daily-note" id="${id}-note" hidden></p>
        <div class="daily-hours" id="${id}-hours" aria-hidden="true"></div>
        <div class="daily-grid">
          <div class="daily-panel">
            <h4>Top devices</h4>
            <ol class="daily-board" id="${id}-board"><li class="daily-empty">Loading…</li></ol>
          </div>
          <div class="daily-panel">
            <h4>${this.labels.items}</h4>
            <ul class="daily-items" id="${id}-items"><li class="daily-empty">Loading…</li></ul>
          </div>
        </div>
        <div class="daily-panel daily-sessions-panel">
          <div class="daily-sessions-head">
            <h4 id="${id}-sess-title">Sessions <span class="sess-count" id="${id}-sess-count"></span></h4>
            <span class="daily-filter-chip" id="${id}-filter" hidden></span>
            <label class="sr-only" for="${id}-search">Search sessions</label>
            <div class="sess-search">
              <svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><circle cx="11" cy="11" r="7" fill="none" stroke="currentColor" stroke-width="2"/><path d="m20 20-3.5-3.5" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
              <input type="search" class="daily-search" id="${id}-search" placeholder="Search device, IP, ${this.labels.noun}…">
            </div>
          </div>
          <div class="table-wrap sess-wrap">
            <table class="daily-table sess-table" aria-labelledby="${id}-sess-title">
              <thead><tr>
                <th scope="col" class="col-time" aria-sort="descending"><button type="button" class="sess-sort" data-act="sort" data-key="start">Time <span class="sess-sort-ind" aria-hidden="true"></span></button></th>
                <th scope="col" class="col-dur"><button type="button" class="sess-sort" data-act="sort" data-key="duration">Duration <span class="sess-sort-ind" aria-hidden="true"></span></button></th>
                <th scope="col" class="col-dev"><button type="button" class="sess-sort" data-act="sort" data-key="device">Device <span class="sess-sort-ind" aria-hidden="true"></span></button></th>
                <th scope="col" class="col-item">${this.kind === 'facebook' ? 'Surface' : 'Game'}</th>
                <th scope="col" class="col-ap">Access point</th>
                <th scope="col" class="col-status">Status</th>
              </tr></thead>
              <tbody id="${id}-rows"><tr><td colspan="6" class="daily-empty">Loading…</td></tr></tbody>
            </table>
          </div>
          <div class="sess-foot">
            <span class="sess-showing" id="${id}-showing"></span>
            <button type="button" class="btn btn-secondary daily-more" id="${id}-more" hidden>Show more</button>
          </div>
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
      // Load straight away: the detector's top cards read today's totals from this report.
      this.load();
      this.timer = setInterval(() => {
        // offsetParent is null while the detector page is hidden.
        if (document.hidden || !this.root.offsetParent) return;
        if (this.data?.isToday || this.day === localIso(new Date())) this.load(true);
        else this.refreshTodayCards();
      }, REFRESH_MS);
    }

    async refreshTodayCards() {
      try {
        fillTodayCards(this.kind, await apiJson(`/api/gaming/daily?kind=${this.kind}`));
      } catch (_) {
        /* keep the last values */
      }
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
      else if (act === 'sort') this.setSort(btn.dataset.key);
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

    setSort(key) {
      // Text sorts start A→Z; time and duration start newest/longest first.
      this.sort = this.sort.key === key
        ? { key, dir: this.sort.dir === 'desc' ? 'asc' : 'desc' }
        : { key, dir: key === 'device' ? 'asc' : 'desc' };
      this.shown = SESSION_PAGE;
      this.root.querySelectorAll('.sess-table th').forEach(th => {
        const b = th.querySelector('[data-key]');
        if (b) th.setAttribute('aria-sort', b.dataset.key === key ? (this.sort.dir === 'asc' ? 'ascending' : 'descending') : 'none');
      });
      this.renderSessions();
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
        if (data.isToday) fillTodayCards(this.kind, data);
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
      const peakVal = Math.max(...values);
      const peakHour = values.indexOf(peakVal);
      const fmtVal = v => (useMinutes ? `${Math.round(v)} min` : `${v} session${v === 1 ? '' : 's'}`);
      this.$(`#${this.uid}-hours`).innerHTML = s.sessions
        ? `<div class="daily-hours-plot">
            <span class="daily-hours-max" aria-hidden="true">${esc(fmtVal(max))}</span>
            <div class="daily-hours-bars">${values
              .map((v, h) => `<span class="daily-hour-col${h > nowHour ? ' future' : ''}" tabindex="0" data-tip="${pad(h)}:00–${pad(h)}:59 · ${esc(fmtVal(v))}" aria-label="${pad(h)}:00 to ${pad(h)}:59, ${esc(fmtVal(v))}">${v > 0 ? `<span class="daily-hour" style="--h:${(v / max).toFixed(3)}"></span>` : ''}</span>`)
              .join('')}</div>
          </div>
          <div class="daily-hours-axis" aria-hidden="true"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>24:00</span></div>
          <div class="daily-hours-caption">${useMinutes ? 'Minutes of activity per hour, added up across devices' : 'Sessions started per hour'}${peakVal > 0 ? ` · busiest ${pad(peakHour)}:00 (${esc(fmtVal(peakVal))})` : ''}</div>`
        : '';
    }

    renderBoard() {
      const board = this.data?.leaderboard || [];
      const el = this.$(`#${this.uid}-board`);
      if (!board.length) {
        el.innerHTML = `<li class="daily-empty">${esc(this.labels.empty)}</li>`;
        return;
      }
      const timed = (this.data.summary?.seconds || 0) > 0;
      const max = Math.max(1, ...board.map(x => (timed ? x.seconds : x.sessions)));
      el.innerHTML = board.slice(0, 10).map((dev, i) => {
        const metric = timed ? dev.seconds : dev.sessions;
        const active = dev.deviceKey === this.deviceFilter;
        return `<li>
          <button type="button" class="daily-board-row${active ? ' active' : ''}" data-act="device" data-key="${esc(dev.deviceKey)}" aria-pressed="${active}" title="Show only this device's sessions">
            <span class="daily-rank">${i + 1}</span>
            <span class="daily-dev">
              <span class="daily-dev-name">${dev.isActive && this.data.isToday ? '<span class="nav-led green" aria-label="live"></span>' : ''}${esc(shortDeviceName(dev.deviceName, dev.ip))}</span>
              <span class="daily-dev-meta">${esc(dev.ip || '')}${dev.topItems?.length ? ' · ' + esc(dev.topItems.join(', ')) : ''}</span>
              <span class="daily-meter" style="--w:${(metric / max).toFixed(3)}"></span>
            </span>
            <span class="daily-dev-stat"><strong>${timed ? fmtDuration(dev.seconds, true, true) : dev.sessions}</strong><small>${timed ? `${dev.sessions} session${dev.sessions === 1 ? '' : 's'}` : `session${dev.sessions === 1 ? '' : 's'}`}</small></span>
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
      const timed = (this.data.summary?.seconds || 0) > 0;
      const metric = x => (timed ? x.seconds : x.sessions);
      const total = items.reduce((a, x) => a + metric(x), 0) || 1;
      el.innerHTML = items.map(x => {
        const share = metric(x) / total;
        return `<li>
          <span class="daily-item-name"><span aria-hidden="true">${esc(x.gameIcon || '')}</span> ${esc(x.gameName)}</span>
          <span class="daily-item-stat">${timed ? fmtDuration(x.seconds, true, true) + ' · ' : ''}${x.sessions} session${x.sessions === 1 ? '' : 's'} · ${x.devices} device${x.devices === 1 ? '' : 's'}</span>
          <span class="daily-meter" style="--w:${share.toFixed(3)}"></span>
        </li>`;
      }).join('');
    }

    renderSessions() {
      const id = this.uid;
      const all = this.data?.sessions || [];
      const q = this.search;
      const startOf = x => Date.parse((x.durationKnown && x.startedAt) || x.lastSeen) || 0;
      const rows = all.filter(x =>
        (!this.deviceFilter || x.deviceKey === this.deviceFilter) &&
        (!q || [x.deviceName, x.ip, x.mac, x.player, x.gameName, x.connectedTo].some(v => String(v || '').toLowerCase().includes(q)))
      );
      const { key, dir } = this.sort;
      const sign = dir === 'asc' ? 1 : -1;
      rows.sort((a, b) => {
        if (key === 'duration') return sign * ((a.durationKnown ? a.seconds : -1) - (b.durationKnown ? b.seconds : -1)) || startOf(b) - startOf(a);
        if (key === 'device') return sign * String(a.deviceName).localeCompare(String(b.deviceName)) || startOf(b) - startOf(a);
        return sign * (startOf(a) - startOf(b));
      });

      const chip = this.$(`#${id}-filter`);
      if (this.deviceFilter) {
        const dev = (this.data.leaderboard || []).find(x => x.deviceKey === this.deviceFilter);
        chip.hidden = false;
        chip.innerHTML = `${esc(dev ? shortDeviceName(dev.deviceName, dev.ip) : 'Device')} <button type="button" data-act="clear-device" aria-label="Show all devices">×</button>`;
      } else {
        chip.hidden = true;
      }
      this.$(`#${id}-sess-count`).textContent = rows.length === all.length ? all.length : `${rows.length} of ${all.length}`;

      // The access point is unknown for every row until the router login works: drop the column then.
      const table = this.root.querySelector('.sess-table');
      table.classList.toggle('no-ap', !all.some(x => x.connectedTo));

      const maxSec = Math.max(1, ...rows.map(x => (x.durationKnown ? x.seconds : 0)));
      const status = x => x.isBlocked
        ? '<span class="sess-status blocked">Blocked</span>'
        : x.isActive
          ? '<span class="sess-status live"><i aria-hidden="true"></i>Live</span>'
          : '<span class="sess-status ended">Ended</span>';
      const timeCell = x => {
        if (!x.durationKnown) return `<span class="sess-time">${fmtClock(x.lastSeen)}</span><span class="sess-sub">start not recorded</span>`;
        const a = fmtClock(x.startedAt);
        const b = fmtClock(x.lastSeen);
        return a === b ? `<span class="sess-time">${a}</span>` : `<span class="sess-time">${a}<span class="sess-dash">–</span>${b}</span>`;
      };
      this.$(`#${id}-rows`).innerHTML = rows.length
        ? rows.slice(0, this.shown).map(x => `<tr class="${x.isActive && !x.isBlocked ? 'is-live' : ''}${x.isBlocked ? ' is-blocked' : ''}">
            <td class="col-time">${timeCell(x)}</td>
            <td class="col-dur"><span class="sess-dur">${fmtDuration(x.seconds, x.durationKnown, true)}</span>${x.durationKnown ? `<span class="sess-dur-bar" style="--w:${(Math.max(x.seconds, 0) / maxSec).toFixed(3)}"></span>` : ''}</td>
            <td class="col-dev"><div class="daily-cell-name" title="${esc(x.deviceName)}">${esc(shortDeviceName(x.deviceName, x.ip))}</div><div class="daily-cell-meta">${esc(x.ip)}${x.player ? ' · ' + esc(x.player) : ''}</div></td>
            <td class="col-item"><span class="sess-item"><span class="sess-item-icon" aria-hidden="true">${esc(x.gameIcon || '•')}</span><span class="sess-item-name">${esc(x.gameName)}</span></span></td>
            <td class="col-ap">${x.connectedTo ? esc(x.connectedTo) : '<span class="sess-sub">—</span>'}</td>
            <td class="col-status">${status(x)}</td>
          </tr>`).join('')
        : `<tr><td colspan="6" class="daily-empty">${all.length ? 'No sessions match the filter.' : esc(this.labels.empty)}</td></tr>`;

      const shownNow = Math.min(rows.length, this.shown);
      this.$(`#${id}-showing`).textContent = rows.length ? `Showing ${shownNow} of ${rows.length}` : '';
      const more = this.$(`#${id}-more`);
      more.hidden = rows.length <= this.shown;
      more.dataset.act = 'more';
      more.textContent = `Show ${Math.min(SESSION_PAGE, rows.length - shownNow)} more`;
    }
  }

  /* Fill the detector's "today" KPI cards (elements marked data-today-kpi="<kind>:<slot>") from
   * today's daily report, so the cards and the Daily report always show the same numbers. */
  function fillTodayCards(kind, data) {
    const set = (slot, text, title) => {
      document.querySelectorAll(`[data-today-kpi="${kind}:${slot}"]`).forEach(el => {
        el.textContent = text;
        if (title !== undefined) el.title = title;
      });
    };
    const s = data.summary || {};
    const timed = s.unknownDurations < s.sessions && s.seconds > 0;
    const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
    set('sessions', s.sessions ?? 0);
    set('sessions-sub', s.sessions
      ? `${plural(s.devices || 0, 'device')}${timed ? ' · ' + fmtDuration(s.seconds) + ' in total' : ''}`
      : `No ${LABELS[kind].noun} activity yet today`);
    const top = (data.topItems || [])[0];
    set('item', top ? top.gameName : 'None yet', top ? top.gameName : '');
    set('item-sub', top
      ? `${timed ? fmtDuration(top.seconds, true, true) + ' · ' : ''}${plural(top.devices, 'device')}`
      : 'Most time spent today');
    const dev = (data.leaderboard || [])[0];
    set('device', dev ? shortDeviceName(dev.deviceName, dev.ip) : 'None yet', dev ? `${shortDeviceName(dev.deviceName, dev.ip)} ${dev.ip || ''}`.trim() : '');
    set('device-sub', dev
      ? `${dev.ip ? dev.ip + ' · ' : ''}${timed ? fmtDuration(dev.seconds, true, true) : plural(dev.sessions, 'session')}${dev.topItems?.length ? ' · ' + dev.topItems.join(', ') : ''}`
      : kind === 'facebook' ? 'Most time on Facebook today' : 'Most time spent today');
  }

  function mountAll() {
    document.querySelectorAll('[data-daily-kind]').forEach(el => {
      if (!el.__dailyReport) el.__dailyReport = new DailyReport(el);
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mountAll);
  else mountAll();
})();
