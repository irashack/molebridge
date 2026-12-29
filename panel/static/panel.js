// Progressive enhancement for the Molebridge panel. Without it the page
// still switches servers through the plain form POST.
(() => {
  'use strict';

  // -- the status, as text ----------------------------------------------------
  // Pure: what the page says about an exit, from /api/status's `verdict` and
  // `result`, in the server's words (TEXT, the page's data-text). The server
  // paints the first page with the same function (panel/app.py describe);
  // panel/js-tests checks that the two agree. No judgment happens here.

  const KINDS = ['overlay', 'sidecar'];
  const isText = (value) => typeof value === 'string';

  // How Diagnostics shows one check. Only `pass` reads as passed.
  function checkText(name, state, result, by, TEXT) {
    if (state === 'not-checked') return TEXT.not_checked.replace('{by}', by[name] || 'another component');
    let text = Object.hasOwn(TEXT.check_state, state) ? TEXT.check_state[state] : TEXT.check_state.unknown;
    const checks = result.checks && typeof result.checks === 'object' ? result.checks : {};
    const check = checks[name] && typeof checks[name] === 'object' ? checks[name] : {};
    if (name === 'peer' && Number.isInteger(check.port) && check.port > 0 && check.port <= 65535) {
      text += ', UDP ' + String(check.port);
    }
    if (name === 'handshake' && (state === 'pass' || state === 'fail') && Number.isInteger(check.age_s)) {
      text += TEXT.handshake_age.replace('{age}', String(check.age_s));
    }
    if (state === 'fail' && isText(check.reason) && Object.hasOwn(TEXT.reason, check.reason)) {
      text = TEXT.reason_format.replace('{text}', text).replace('{reason}', TEXT.reason[check.reason]);
    }
    return text;
  }

  // The failover line: on a connected verdict on a backup (the verdict's
  // `failover`), the backup and when the selected server is tried again; on
  // a failed or unknown one whose episode found no backup (reason
  // failover-exhausted), that the selected server is retried.
  function failoverNote(verdict, state, reasons, result, TEXT) {
    const f = verdict.failover && typeof verdict.failover === 'object' ? verdict.failover : null;
    if (state === 'ok' && f && isText(f.from) && isText(f.to)) {
      const since = isText(f.since) && f.since ? TEXT.failover.since.replace('{at}', () => f.since.slice(11, 16)) : '';
      const pattern = isText(f.next_return_at) && f.next_return_at
        ? TEXT.failover.backup.replace('{at}', () => f.next_return_at.slice(11, 16)) : TEXT.failover.manual;
      return pattern.replace('{to}', () => f.to).replace('{from}', () => f.from).replace('{since}', () => since);
    }
    if (!['failed', 'unknown'].includes(state) || !reasons.includes('failover-exhausted')) return '';
    const member = result.failover && typeof result.failover === 'object' ? result.failover : {};
    const phases = ['trying', 'on-backup', 'returning', 'exhausted'];
    if (!isText(member.from) || !member.from || !phases.includes(member.phase)) return '';
    return TEXT.failover.exhausted.replace('{from}', () => member.from);
  }

  function describe(data, TEXT) {
    const verdict = data.verdict;
    const result = data.result && typeof data.result === 'object' ? data.result : {};
    const state = verdict.state;
    const kind = KINDS.includes(verdict.kind) ? verdict.kind : 'overlay';
    const tier = state === 'ok' && ['provider', 'tunnel'].includes(verdict.tier) ? verdict.tier : null;
    const message = isText(verdict.message) ? verdict.message : '';
    const reasons = Array.isArray(verdict.reasons) ? verdict.reasons : [];
    let note = '';
    if (state === 'failed') note = message || TEXT.failed;
    else if (state === 'unknown') {
      const stale = ['status-stale', 'no-status', 'exit-unreachable'].some((r) => reasons.includes(r));
      note = message || (stale ? TEXT.stale : TEXT.unverified);
    }
    let next = '';
    const action = verdict.next_action;
    if (['failed', 'unknown'].includes(state) && Object.hasOwn(TEXT.next, action ?? '') && isText(verdict.next_action_at)) {
      next = TEXT.next[action].replace('{at}', verdict.next_action_at.slice(11, 19));
    }
    // The requested server left the provider's list and the exit says which
    // one it runs instead (the record's `moved`, for its own server only).
    let moved = '';
    const move = result.moved && typeof result.moved === 'object' ? result.moved : {};
    if (state === 'ok' && isText(move.from) && move.from && isText(move.to) && move.to && result.server === move.to) {
      moved = TEXT.moved.replace('{from}', () => move.from).replace('{to}', () => move.to);
    }
    const failover = failoverNote(verdict, state, reasons, result, TEXT);
    const by = verdict.not_checked_by || {};
    const checks = verdict.checks || {};
    const port = result.forwarded_port;
    const ip = result.egress_ip;
    return {
      state, label: verdict.label, kind,
      connection: TEXT.connection[kind][state],
      tier, tunnel_only: tier === 'tunnel',
      // Only a connected exit's egress address is its own.
      ip: state === 'ok' && isText(ip) && ip ? ip : '—',
      note, next, moved, failover,
      fields: {
        status: isText(result.status) ? result.status : '(unknown)',
        message: isText(result.message) ? result.message : '',
        egress: `${isText(result.egress_city) ? result.egress_city : '(unknown)'}, ${isText(result.egress_country) ? result.egress_country : '(unknown)'}`,
        egress_tier: TEXT.tier[tier || 'none'],
        forwarded_port: Number.isInteger(port) ? String(port) : 'none',
        checked_at: isText(result.checked_at) ? result.checked_at : '(unknown)',
      },
      checks: Object.keys(checks).map((name) => ({
        name, label: TEXT.checks[name], state: checks[name],
        text: checkText(name, checks[name], result, by, TEXT),
      })),
    };
  }

  // The proxy view: what the page says about the exit's proxy, from
  // /api/status's `proxy`, in the server's words (TEXT.proxy). The server's
  // describeProxy (internal/panel/proxy.go) is the same function. It never
  // touches the exit's own status above.
  const PROXY_STATES = ['ok', 'refusing', 'degraded', 'failed', 'unknown'];
  const PROXY_BENCH_SHOWN = 50;
  const isCount = (value) => Number.isInteger(value);

  function describeProxy(proxy, TEXT) {
    const P = TEXT.proxy;
    const p = proxy && typeof proxy === 'object' ? proxy : {};
    const state = PROXY_STATES.includes(p.state) ? p.state : 'unknown';
    const reasons = Array.isArray(p.reasons) ? p.reasons : [];
    const note = reasons.filter((r) => isText(r) && Object.hasOwn(P.reason, r)).map((r) => P.reason[r]).join(' ');
    const view = {
      state, label: isText(p.label) ? p.label : '', guarantee: P.guarantee, note,
      fields: {
        listen: isText(p.listen) ? p.listen : P.none,
        sessions: isCount(p.sessions) ? String(p.sessions) : P.none,
        connections: P.none,
        servers: P.none,
        message: isText(p.message) ? p.message : P.none,
        checked_at: isText(p.checked_at) ? p.checked_at : P.none,
      },
      benched: [],
      more: '',
    };
    const c = p.connections && typeof p.connections === 'object' ? p.connections : null;
    if (c && isCount(c.open) && isCount(c.total) && isCount(c.failed)) {
      view.fields.connections = P.connections.replace('{open}', String(c.open))
        .replace('{total}', String(c.total)).replace('{failed}', String(c.failed));
    }
    const s = p.servers && typeof p.servers === 'object' ? p.servers : null;
    if (s && isCount(s.known) && isCount(s.usable) && Array.isArray(s.benched)) {
      view.fields.servers = P.servers.replace('{known}', String(s.known)).replace('{usable}', String(s.usable))
        .replace('{benched}', String(s.benched.length));
      for (const entry of s.benched.slice(0, PROXY_BENCH_SHOWN)) {
        const b = entry && typeof entry === 'object' ? entry : {};
        const until = isText(b.until) ? b.until : '';
        view.benched.push({
          server: isText(b.server) ? b.server : P.none,
          until: P.until.replace('{at}', () => until.slice(11, 19)),
          reason: isText(b.reason) ? b.reason : '',
        });
      }
      if (s.benched.length > PROXY_BENCH_SHOWN) {
        view.more = P.more.replace('{n}', String(s.benched.length - PROXY_BENCH_SHOWN));
      }
    }
    return view;
  }

  // A polling loop that rests while the page is hidden. run() answers the
  // delay before the next run, or 0 to stop (the page is reloading). A run
  // that finds the page hidden schedules nothing; resume(), on becoming
  // visible, runs at once and starts the loop again. At most one timer is
  // pending, so a resume during a run doesn't double the loop.
  function makePoller(run, timers, isHidden) {
    let timer = 0;
    let stopped = false;
    function schedule(delay) {
      timers.clear(timer);
      timer = 0;
      if (delay && !stopped) timer = timers.set(tick, delay);
    }
    async function tick() {
      timer = 0;
      if (stopped || isHidden()) return;
      const delay = await run();
      if (!delay) stopped = true;
      schedule(delay);
    }
    return {
      start: schedule,
      resume() {
        if (isHidden()) return;
        schedule(0);
        tick();
      },
    };
  }

  // A multi-provider exit's status line: the verdict's label with the
  // provider and the server ("Connected: PIA, us_chicago"); only the label
  // while nothing says which provider the exit is on. render.go providerLine
  // says the same.
  function providerLine(label, providerLabel, server) {
    const text = label ? label.charAt(0).toUpperCase() + label.slice(1) : '';
    if (!providerLabel) return text;
    return server ? `${text}: ${providerLabel}, ${server}` : `${text}: ${providerLabel}`;
  }

  // Whether /api/status names another server list than the one the page was
  // rendered from (its data-catalogue; server.go catalogueRevision). An
  // answer without a revision, from an older panel, changes nothing.
  function catalogueChanged(pageRevision, data) {
    const revision = data && typeof data === 'object' ? data.catalogue : undefined;
    return isText(revision) && revision !== (pageRevision || '');
  }

  // The countries open after the list is replaced, by name: the ones the
  // viewer had open, or on a page that listed nothing before, the ones the
  // server opened (the current server's). `fresh` is the new list in order,
  // as { name, open } with the server's choice.
  function openAfterRefresh(fresh, previousOpen, hadList) {
    return new Set(fresh.filter((c) => (hadList ? previousOpen.has(c.name) : c.open)).map((c) => c.name));
  }

  // Where servers are, from the page's data-servers or an /api/latency
  // answer's `servers`: [host, { label, details, city, country, flag }] for
  // each entry whose name is a server name (hostRe) and whose members are
  // text. The page lists most countries as summaries, so this is how it
  // shows a server whose country it hasn't fetched (Saved, Fastest, the
  // current exit).
  function readServers(servers, hostRe) {
    if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return [];
    const out = [];
    for (const [host, s] of Object.entries(servers)) {
      if (!hostRe.test(host) || !s || typeof s !== 'object') continue;
      const fields = ['label', 'details', 'city', 'country', 'flag'];
      if (!fields.every((f) => isText(s[f]))) continue;
      out.push([host, Object.fromEntries(fields.map((f) => [f, s[f]]))]);
    }
    return out;
  }

  // What a page forgets when the server list is replaced: where servers are
  // (relayInfo), their times (latency) and the names already looked up. All
  // of it was the old list's: a server it dropped would stay in Saved and
  // Fastest, and a list that was timed would not be timed again.
  function forgetServers(...stores) {
    for (const store of stores) store.clear();
  }

  // Under Node (panel/js-tests), only the helpers above load.
  if (typeof module === 'object' && module?.exports) {
    module.exports = { describe, checkText, describeProxy, makePoller, providerLine, catalogueChanged, openAfterRefresh, readServers, forgetServers };
    return;
  }

  const page = document.querySelector('.page');
  const form = document.getElementById('select-form');
  if (!page) return;
  const configured = page.dataset.configured || '';
  const kind = KINDS.includes(page.dataset.kind) ? page.dataset.kind : 'overlay';
  // The server's wording; see describe above.
  let TEXT;
  try {
    TEXT = JSON.parse(page.dataset.text || '');
  } catch {
    return;
  }

  const embed = document.body.classList.contains('embed');
  // Set when this panel serves several exits: every request names the exit.
  const exitId = page.dataset.exit || '';
  // Set on a multi-provider exit's page: the provider whose servers it lists,
  // the provider of the server it shows, and whether the list is another
  // provider's than the one in use (picking from it moves every device).
  const listedProvider = page.dataset.listedProvider || '';
  const shownProviderAtLoad = page.dataset.shownProvider || '';
  const foreign = page.dataset.foreign === '1';
  const providerTabs = new Set(Array.from(page.querySelectorAll('[data-provider-tab]'), (t) => t.dataset.providerTab));
  const scope = listedProvider ? { provider: listedProvider } : {};
  const withExit = (params = {}) =>
    new URLSearchParams(exitId ? { exit: exitId, ...scope, ...params } : { ...scope, ...params });
  const FASTEST_COUNT = embed ? 5 : 8;
  const SAVED_COUNT = embed ? 3 : 5;
  // The server list as rendered. refreshList replaces it when the exit's
  // catalogue changes, and indexList reads it again.
  let chips = [];
  let chipByHost = new Map();
  let countries = [];
  let regionRows = [];
  function indexList() {
    chips = Array.from(document.querySelectorAll('.relay'));
    chipByHost = new Map(chips.map((c) => [c.dataset.host, c]));
    countries = Array.from(document.querySelectorAll('.country'));
    regionRows = chips.filter((c) => c.classList.contains('region'));
    for (const c of chips) {
      const { label = c.dataset.host, details = '', city = '', country = '', flag = '' } = c.dataset;
      relayInfo.set(c.dataset.host, { label, details, city, country, flag });
    }
  }
  const latency = new Map();
  let desired = page.dataset.desired;
  const live = page.querySelector('[data-announce]');
  // The button awaiting a confirming second click.
  let armed = null;
  let armTimer = 0;

  function announce(text) {
    if (live) live.textContent = text;
  }

  // Animate a change of the page in place when the browser can and the
  // viewer hasn't asked for less motion; otherwise just make it.
  const lessMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)');
  function transition(update) {
    if (document.startViewTransition && !lessMotion?.matches && document.visibilityState === 'visible') {
      // A skipped transition still runs the update; nothing to report.
      const t = document.startViewTransition(update);
      for (const done of [t.ready, t.updateCallbackDone, t.finished]) done?.catch(() => {});
    } else {
      update();
    }
  }

  // -- per-browser storage ---------------------------------------------------
  // Saved servers and filters stay in this browser; the panel only ever
  // receives a switch request. Stored values are untrusted: anything not
  // shaped like a relay name is dropped, and only catalogued relays are shown.

  // The provider's server names (Mullvad relay hostnames, PIA region ids),
  // from the registry's pattern; without one nothing stored is trusted.
  const HOST_RE = new RegExp(`^(?:${page.dataset.serverPattern || '(?!)'})$`);
  // Each exit keeps its own saved servers; a single-exit panel keeps the
  // original keys so nothing saved before is lost.
  // A multi-provider exit keeps them per provider: each has its own names.
  const KEY_PREFIX = (exitId ? `molebridge.${exitId}.` : 'molebridge.') + (listedProvider ? `${listedProvider}.` : '');
  const PINNED_KEY = `${KEY_PREFIX}pinned`;
  const RECENT_KEY = `${KEY_PREFIX}recent`;
  const FILTERS_KEY = `${KEY_PREFIX}filters`;
  const SWITCH_KEY = `${KEY_PREFIX}switching`;

  // A short, per-tab success moment only after this request was seen applying.
  // Storage is optional; verification continues to come from the applier.
  function rememberSwitch(state) {
    try {
      if (state === 'applying') sessionStorage.setItem(SWITCH_KEY, page.dataset.request);
      else {
        const request = sessionStorage.getItem(SWITCH_KEY);
        sessionStorage.removeItem(SWITCH_KEY);
        if (state === 'ok' && request && request === page.dataset.request) {
          page.classList.add('just-verified');
          announce('Exit switch verified.');
          setTimeout(() => page.classList.remove('just-verified'), 1400);
        }
      }
    } catch { /* Storage can be disabled in an iframe or private browser. */ }
  }
  rememberSwitch(page.dataset.state);

  function load(key) {
    try {
      const value = JSON.parse(localStorage.getItem(key) || '[]');
      return Array.isArray(value) ? value.filter((v) => typeof v === 'string').slice(0, 20) : [];
    } catch {
      return [];
    }
  }

  function save(key, value) {
    try {
      localStorage.setItem(key, JSON.stringify(value));
    } catch {
      // Private mode or blocked storage: saving is a convenience only.
    }
  }

  let pinned = load(PINNED_KEY).filter((h) => HOST_RE.test(h));
  let recent = load(RECENT_KEY).filter((h) => HOST_RE.test(h));

  // Every server the page knows the place of: its chips (indexList), the
  // page's data-servers and the latency answers (readServers). Only
  // catalogued servers get here, so it also says which stored names count.
  const relayInfo = new Map();
  function learn(servers) {
    for (const [host, info] of readServers(servers, HOST_RE)) relayInfo.set(host, info);
  }
  function learnPage(el) {
    try {
      learn(JSON.parse(el.dataset.servers || '{}'));
    } catch { /* nothing known beyond the chips */ }
  }
  learnPage(page);
  indexList();

  // The provider's short name for a server ('wg-001', 'us9001'), as rendered.
  const relayLabel = (host) => relayInfo.get(host)?.label || host;
  const placeOf = (host) => {
    const info = relayInfo.get(host);
    return info ? `${info.city} (${host})` : host;
  };

  // -- latency -------------------------------------------------------------

  const msClass = (ms) =>
    ms == null ? 'ms-down' : ms < 60 ? 'ms-fast' : ms < 150 ? 'ms-ok' : 'ms-slow';
  const msText = (ms) => (ms == null ? 'timeout' : `${Math.round(ms)} ms`);

  function paintMs(el, ms) {
    if (!el) return;
    const text = msText(ms);
    const tone = msClass(ms);
    if (el.textContent === text && el.classList.contains(tone)) return;
    // The bars grow in once, when a value first arrives.
    const first = el.dataset.measured !== '1';
    el.dataset.measured = '1';
    el.textContent = text;
    el.className = `ms ${tone}${first && ms != null ? ' ms-arrived' : ''}`;
  }

  function clearMs(el) {
    el.textContent = '';
    el.className = 'ms';
    delete el.dataset.measured;
  }

  function bestOf(hosts) {
    let best;
    for (const h of hosts) {
      const ms = latency.get(h);
      if (ms != null && (best === undefined || ms < best)) best = ms;
    }
    return best;
  }

  function paint() {
    for (const [host, ms] of latency) {
      const chip = chipByHost.get(host);
      if (chip) paintMs(chip.querySelector('[data-ms]'), ms);
    }
    for (const city of document.querySelectorAll('.city[data-search]')) {
      const cityChips = Array.from(city.querySelectorAll('.relay'));
      const measured = cityChips.filter((c) => latency.has(c.dataset.host));
      if (!measured.length) continue;
      const best = bestOf(measured.map((c) => c.dataset.host));
      paintMs(city.querySelector('[data-city-ms]'), best ?? null);
      // Fastest relays first once the whole city is measured.
      if (measured.length === cityChips.length) {
        const rank = (c) => latency.get(c.dataset.host) ?? Infinity;
        const sorted = [...cityChips].sort((a, b) => rank(a) - rank(b));
        if (sorted.some((c, i) => c !== cityChips[i])) {
          // Moving a focused server would drop its focus: put it back.
          const focused = city.contains(document.activeElement) ? document.activeElement : null;
          city.querySelector('.relays').append(...sorted);
          focused?.focus({ preventScroll: true });
        }
      }
    }
    // A country's best, from every timed server known to be in it: its
    // servers need not have been fetched.
    const byCountry = new Map();
    for (const [host, ms] of latency) {
      const name = relayInfo.get(host)?.country;
      if (name === undefined) continue;
      const prev = byCountry.get(name);
      if (prev === undefined || (ms != null && (prev === null || ms < prev))) byCountry.set(name, ms);
    }
    for (const country of countries) {
      if (byCountry.has(country.dataset.country)) paintMs(country.querySelector('[data-country-ms]'), byCountry.get(country.dataset.country));
    }
    const shown = shownServer();
    if (latency.has(shown)) paintMs(page.querySelector('[data-current-ms]'), latency.get(shown));
    renderFastest();
    renderSaved();
    renderCountryFastest();
  }

  // One latency request at a time from this page, in order: the panel runs
  // one per exit and answers 429 while it is busy, so a request that still
  // meets 429 (another tab) waits and tries again a few times.
  let latencyQueue = Promise.resolve();
  function measure(params) {
    const run = latencyQueue.then(() => measureNow(params));
    latencyQueue = run.catch(() => {});
    return run;
  }

  async function measureNow(params) {
    for (let attempt = 0; ; attempt += 1) {
      const res = await fetch(`/api/latency?${withExit(params)}`, { cache: 'no-store' });
      if (res.status === 429 && attempt < 4) {
        await new Promise((resolve) => setTimeout(resolve, 1500 * (attempt + 1)));
        continue;
      }
      if (!res.ok) throw new Error(`latency ${res.status}`);
      const data = await res.json();
      learn(data.servers);
      for (const [host, ms] of Object.entries(data.latency || {})) latency.set(host, ms);
      paint();
      return data;
    }
  }

  // -- list rows -------------------------------------------------------------

  // One row: optional mark, flag, place, latency, and a Switch button unless
  // the row is the connected server.
  function buildRow(host, ms, { current = false, mark = '', markLabel = '', prefix = '', relay = false } = {}) {
    const info = relayInfo.get(host);
    const li = document.createElement('li');
    li.className = 'fastest-item';
    if (current) li.classList.add('is-current');

    if (mark) {
      const m = document.createElement('span');
      m.className = 'saved-mark';
      m.textContent = mark;
      m.title = markLabel;
      m.setAttribute('aria-label', markLabel);
      li.append(m);
    }

    const flag = document.createElement('span');
    flag.className = 'flag';
    flag.textContent = info.flag;

    const place = document.createElement('span');
    place.className = 'fastest-place';
    const city = document.createElement('span');
    city.className = 'fastest-city';
    city.textContent = info.city;
    const rest = document.createElement('span');
    rest.className = 'subdue';
    // A place named for its whole country (PIA's "Switzerland") says it once.
    rest.textContent = relay ? ` · ${relayLabel(host)}` :
      info.city === info.country ? '' : `, ${info.country}`;
    if (prefix) place.append(prefix);
    place.append(city, rest);

    const msEl = document.createElement('span');
    msEl.className = 'ms';
    if (latency.has(host)) paintMs(msEl, ms);

    li.append(flag, place, msEl);
    // Connected, or already being switched to: nothing to request.
    if (!current || !['ok', 'applying'].includes(page.dataset.state)) {
      const btn = document.createElement('button');
      btn.type = 'submit';
      btn.name = 'server';
      btn.value = host;
      btn.className = 'relay-switch';
      btn.textContent = 'Switch';
      li.append(btn);
    }
    return li;
  }

  // Re-rendering a list would silently drop an armed confirmation, or pull
  // a focused button out from under the keyboard; the next render catches up.
  function replaceRows(list, rows) {
    if (armed && list.contains(armed)) return;
    if (list.contains(document.activeElement) && document.activeElement !== list) return;
    list.replaceChildren(...rows);
  }

  // -- fastest list --------------------------------------------------------

  const fastestSection = document.getElementById('fastest');
  const fastestList = page.querySelector('[data-fastest]');
  const retest = page.querySelector('[data-retest]');

  function renderFastest() {
    // Best measured relay per city.
    const perCity = new Map();
    for (const [host, ms] of latency) {
      const info = relayInfo.get(host);
      if (!info || ms == null) continue;
      const key = `${info.country}|${info.city}`;
      const prev = perCity.get(key);
      if (!prev || ms < prev.ms) perCity.set(key, { host, ms, info });
    }
    const top = [...perCity.values()].sort((a, b) => a.ms - b.ms).slice(0, FASTEST_COUNT);
    if (!top.length) return;
    const currentCity = foreign ? undefined : relayInfo.get(desired);
    replaceRows(
      fastestList,
      top.map(({ host, ms, info }) =>
        buildRow(host, ms, {
          current:
            !!currentCity &&
            currentCity.city === info.city &&
            currentCity.country === info.country,
        }),
      ),
    );
  }

  function message(list, text) {
    const li = document.createElement('li');
    li.className = 'subdue';
    li.textContent = text;
    list.replaceChildren(li);
  }

  // Placeholder rows the size of the answer, so the list doesn't jump.
  function showSkeleton() {
    // The server counts the places: most of their servers aren't in the page.
    const places = Number(page.dataset.places) || 1;
    const rows = Array.from({ length: Math.max(1, Math.min(FASTEST_COUNT, places)) }, () => {
      const li = document.createElement('li');
      li.className = 'fastest-item';
      li.dataset.skeleton = '';
      li.setAttribute('aria-hidden', 'true');
      const line = document.createElement('span');
      line.className = 'skeleton-line';
      li.append(line);
      return li;
    });
    fastestList.replaceChildren(...rows);
  }

  async function sweep(force) {
    if (!fastestSection) return;
    fastestSection.hidden = false;
    retest.disabled = true;
    fastestList.setAttribute('aria-busy', 'true');
    if (force) {
      // Keep the old rows in view, dimmed, until the new answers replace
      // them; every other measurement starts over.
      fastestList.classList.add('is-refreshing');
      latency.clear();
      for (const el of page.querySelectorAll('[data-ms], [data-city-ms], [data-country-ms], [data-current-ms]')) clearMs(el);
      countryMeasured.clear();
    }
    if (!fastestList.querySelector('.fastest-item:not([data-skeleton])')) showSkeleton();
    // Every stored name, not only the known ones: the answer says where each
    // catalogued one is, and Saved shows them from then on.
    const hosts = [shownServer(), ...pinned, ...recent].filter(Boolean);
    try {
      await measure({ scope: 'cities', hosts: [...new Set(hosts)].join(','), ...(force ? { fresh: '1' } : {}) });
      if (![...latency.values()].some((ms) => ms != null)) message(fastestList, 'No relays answered.');
    } catch {
      message(fastestList, 'Latency check failed.');
    } finally {
      retest.disabled = false;
      fastestList.classList.remove('is-refreshing');
      fastestList.removeAttribute('aria-busy');
    }
    // Countries opened before the sweep finished get their full measurement.
    for (const d of document.querySelectorAll('.country[open]')) openCountry(d);
  }

  retest?.addEventListener('click', () => sweep(true));

  // -- saved: pinned and recent servers --------------------------------------

  const savedSection = document.getElementById('saved');
  const savedList = page.querySelector('[data-saved]');
  const pinButton = page.querySelector('[data-pin]');

  function savedRows() {
    const actual = page.dataset.actual;
    const rows = pinned.filter((h) => relayInfo.has(h)).map((h) => [h, '★', 'Pinned']);
    for (const h of recent) {
      if (relayInfo.has(h) && h !== actual && !pinned.includes(h)) rows.push([h, '↺', 'Recent']);
    }
    return rows.slice(0, SAVED_COUNT);
  }

  function renderSaved() {
    if (!savedSection) return;
    const rows = savedRows();
    savedSection.hidden = !rows.length;
    replaceRows(
      savedList,
      rows.map(([h, mark, label]) =>
        buildRow(h, latency.get(h), { current: !foreign && h === desired, mark, markLabel: label, relay: true }),
      ),
    );
  }

  // The server shown in Current exit.
  const shownServer = () => (page.dataset.state === 'applying' ? desired : page.dataset.actual);

  function paintPin() {
    const host = shownServer();
    if (!pinButton) return;
    // The server shown is another provider's than the listed one.
    pinButton.hidden = foreign || !relayInfo.has(host);
    const on = pinned.includes(host);
    pinButton.textContent = on ? '★' : '☆';
    pinButton.setAttribute('aria-pressed', String(on));
    const label = on ? 'Unpin this server' : 'Pin this server';
    pinButton.setAttribute('aria-label', label);
    pinButton.title = label;
  }

  pinButton?.addEventListener('click', () => {
    const host = shownServer();
    if (foreign || !relayInfo.has(host)) return;
    const on = pinned.includes(host);
    pinned = on ? pinned.filter((h) => h !== host) : [host, ...pinned].slice(0, 10);
    save(PINNED_KEY, pinned);
    announce(on ? `Unpinned ${placeOf(host)}` : `Pinned ${placeOf(host)}`);
    paintPin();
    renderSaved();
    if (!on && !latency.has(host)) measure({ hosts: host }).catch(() => {});
  });

  // A verified connection is remembered as recent.
  function noteRecent() {
    const actual = page.dataset.actual;
    if (foreign || page.dataset.state !== 'ok' || !relayInfo.has(actual) || recent[0] === actual) return;
    recent = [actual, ...recent.filter((h) => h !== actual)].slice(0, 5);
    save(RECENT_KEY, recent);
  }
  noteRecent();

  // -- countries: fetched and measured lazily on open ---------------------
  // The first page lists most countries as summaries (render.go
  // countryTree); opening one fetches its servers from /api/servers, in
  // place of the link that opens them without this script.

  const countryLoads = new Map();
  function loadCountry(details) {
    if (details.dataset.loaded === '1') return Promise.resolve();
    const name = details.dataset.country;
    if (countryLoads.has(name)) return countryLoads.get(name);
    const run = (async () => {
      const res = await fetch(`/api/servers?${withExit({ country: name })}`, { cache: 'no-store' });
      // The session ended: reloading leads to sign-in.
      if (res.status === 401) {
        location.reload();
        return;
      }
      if (!res.ok) throw new Error(`servers ${res.status}`);
      const data = await res.json();
      // A list replaced meanwhile (refreshList) has its own country.
      if (!details.isConnected || data.country !== name || typeof data.html !== 'string') return;
      // The server escaped every value in it, as for the first page.
      const template = document.createElement('template');
      template.innerHTML = data.html;
      details.querySelector('.cities').replaceChildren(template.content);
      details.dataset.loaded = '1';
      indexList();
      applyFilter(false);
      paint();
    })().finally(() => countryLoads.delete(name));
    countryLoads.set(name, run);
    return run;
  }

  // Opening a country: its servers, then their latency. A failed fetch
  // leaves the link to the country's page.
  function openCountry(details) {
    return loadCountry(details).then(() => measureCountry(details)).catch(() => {});
  }

  const countryMeasured = new Set();
  function measureCountry(details) {
    if (countryMeasured.has(details) || details.dataset.loaded !== '1') return;
    countryMeasured.add(details);
    for (const el of details.querySelectorAll('.relay [data-ms]')) {
      if (!el.textContent) {
        el.textContent = '…';
        el.className = 'ms ms-pending';
      }
    }
    measure({ country: details.dataset.country }).then((data) => {
      // Servers left out of a sample are not pending any more.
      for (const chip of details.querySelectorAll('.relay')) {
        const el = chip.querySelector('[data-ms]');
        if (el && !latency.has(chip.dataset.host) && el.classList.contains('ms-pending')) {
          el.textContent = '';
          el.className = 'ms';
        }
      }
      // A large country is timed on a sample; say so beside its size.
      const sample = data && data.country;
      const meta = details.querySelector('.country-meta');
      if (!meta || !sample || !(sample.probed < sample.total) || meta.dataset.sampled) return;
      meta.dataset.sampled = '1';
      details.dataset.sampled = '1';
      meta.textContent += ` · ${sample.probed} timed`;
      meta.title = `Latency measured for ${sample.probed} of ${sample.total} servers`;
      renderCountryFastest();
    }).catch(() => countryMeasured.delete(details));
  }

  // Only a person opening a country probes it; the filter opening every
  // match must not fan out across the whole relay list. Delegated, so a
  // replaced list (refreshList) needs nothing bound again.
  document.addEventListener('click', (e) => {
    const summary = e.target instanceof Element ? e.target.closest('.country > summary') : null;
    if (!summary) return;
    const details = summary.parentElement;
    // Only a country someone opens animates; search opens many at once.
    details.classList.add('motion-disclosure');
    if (!details.open) openCountry(details);
  });
  // toggle doesn't bubble: listen while it is captured.
  document.addEventListener('toggle', (e) => {
    if (e.target instanceof Element && e.target.matches('.country')) renderCountryFastest();
  }, true);

  // One "Fastest" line in an open, fully measured country with a choice to make.
  function renderCountryFastest() {
    for (const details of document.querySelectorAll('.country')) {
      const cities = details.querySelector('.cities');
      let list = cities.querySelector('[data-country-fastest]');
      const shown = Array.from(details.querySelectorAll('.relay:not(.is-filtered)'), (c) => c.dataset.host);
      const measured = shown.filter((h) => latency.has(h));
      let best = null;
      for (const h of measured) {
        const ms = latency.get(h);
        if (ms != null && (best === null || ms < latency.get(best))) best = h;
      }
      // A sampled country ranks the servers it timed.
      const complete = measured.length === shown.length || details.dataset.sampled === '1';
      if (!details.open || shown.length < 2 || !complete || best === null) {
        list?.remove();
        continue;
      }
      if (!list) {
        list = document.createElement('ol');
        list.className = 'fastest-list country-fastest';
        list.dataset.countryFastest = '';
        cities.prepend(list);
      }
      replaceRows(list, [buildRow(best, latency.get(best), { current: best === desired, prefix: 'Fastest: ', relay: true })]);
    }
  }

  // -- filters ---------------------------------------------------------------

  const filter = page.querySelector('[data-filter]');
  if (filter) filter.hidden = false;
  const filterEmpty = page.querySelector('[data-filter-empty]');
  let initiallyOpen = new Set(countries.filter((d) => d.open));
  const filtersToggle = page.querySelector('[data-filters-toggle]');
  const filtersRow = document.getElementById('relay-filters');
  const attrChips = Array.from(page.querySelectorAll('[data-attr-filter]'));
  const active = new Set(load(FILTERS_KEY).filter((k) => attrChips.some((c) => c.dataset.attrFilter === k)));

  const chipAllowed = (chip) => [...active].every((key) => chip.dataset[key] === '1');
  // A country whose servers aren't in the page says which attributes any of
  // them has; the filters keep it when every active one is among them.
  const countryAllowed = (d) => [...active].every((key) => d.dataset[key] === '1');
  // A search opens the countries it matches, and fetches their servers, only
  // when there are at most this many; otherwise they are listed closed.
  const SEARCH_OPENS = 8;

  // setOpen: open the matches (or, with no search, the countries open at
  // load); false keeps the countries as they are, after a country's
  // servers arrive.
  function applyFilter(setOpen = true) {
    const q = filter ? filter.value.trim().toLowerCase() : '';
    for (const d of countries) d.classList.remove('motion-disclosure');
    for (const chip of chips) chip.classList.toggle('is-filtered', !chipAllowed(chip));
    // Region rows stand alone, outside any country.
    for (const row of regionRows) {
      if (q && !row.dataset.search.includes(q)) row.classList.add('is-filtered');
    }
    const hits = [];
    for (const d of countries) {
      let countryHit = !q || d.dataset.search.includes(q);
      const nameHit = !q || d.dataset.country.toLowerCase().includes(q);
      let any = false;
      if (d.dataset.loaded === '1') {
        for (const c of d.querySelectorAll('.city[data-search]')) {
          const cityHit = nameHit || c.dataset.search.includes(q);
          // A city's terms have the full server names.
          countryHit ||= cityHit;
          const show = cityHit && !!c.querySelector('.relay:not(.is-filtered)');
          c.classList.toggle('is-filtered', !show);
          any ||= show;
        }
      } else {
        any = countryAllowed(d);
      }
      d.classList.toggle('is-filtered', !countryHit || !any);
      if (q && countryHit && any) hits.push(d);
    }
    if (setOpen) {
      const opens = hits.length <= SEARCH_OPENS;
      for (const d of countries) d.open = q ? opens && hits.includes(d) : initiallyOpen.has(d);
      if (q && opens) for (const d of hits) loadCountry(d).catch(() => {});
    }
    const items = countries.length ? countries : regionRows;
    if (filterEmpty) filterEmpty.hidden = !items.length || items.some((el) => !el.classList.contains('is-filtered'));
    renderCountryFastest();
  }

  function paintFilters() {
    for (const c of attrChips) c.setAttribute('aria-pressed', String(active.has(c.dataset.attrFilter)));
    if (filtersToggle) filtersToggle.textContent = active.size ? `Filters (${active.size})` : 'Filters';
  }

  if (filtersToggle && filtersRow) {
    filtersToggle.hidden = false;
    // A saved filter hides servers, so show why.
    if (active.size) {
      filtersRow.hidden = false;
      filtersToggle.setAttribute('aria-expanded', 'true');
    }
    filtersToggle.addEventListener('click', () => {
      const open = filtersRow.hidden;
      filtersRow.hidden = !open;
      filtersToggle.setAttribute('aria-expanded', String(open));
    });
    for (const c of attrChips) {
      c.addEventListener('click', () => {
        const key = c.dataset.attrFilter;
        if (active.has(key)) active.delete(key);
        else active.add(key);
        save(FILTERS_KEY, [...active]);
        paintFilters();
        applyFilter();
      });
    }
    paintFilters();
    if (active.size) applyFilter();
  }

  filter?.addEventListener('input', applyFilter);
  // A narrow filter (at most one probe batch of relays) measures what it shows.
  let filterTimer = 0;
  filter?.addEventListener('input', () => {
    clearTimeout(filterTimer);
    if (!filter.value.trim()) return;
    filterTimer = setTimeout(() => {
      const visible = chips
        .filter((c) => !c.closest('.is-filtered') && !latency.has(c.dataset.host))
        .map((c) => c.dataset.host);
      if (visible.length && visible.length <= 64) measure({ hosts: visible.join(',') }).catch(() => {});
    }, 400);
  });

  // -- switching: click once to arm, again to confirm -----------------------

  // On a multi-provider exit, listing another provider than the one in use:
  // the page's warning that every device on the exit moves.
  const providerWarning = page.querySelector('[data-provider-warning]');

  function disarm() {
    if (!armed) return;
    const btn = armed;
    armed = null;
    clearTimeout(armTimer);
    providerWarning?.classList.remove('is-armed');
    btn.classList.remove('is-armed');
    btn.style.minInlineSize = '';
    btn.removeEventListener('blur', disarm);
    if ('label' in btn.dataset) {
      (btn.querySelector('[data-arm-text]') || btn).textContent = btn.dataset.label;
      delete btn.dataset.label;
    }
  }

  // Delegated from the document: Retry sits outside the form element.
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('button[name="server"]');
    if (!btn || btn.form !== form) return;
    // Re-requesting the server being switched to would restart that switch.
    // A connected PIA region may be chosen again: PIA registers anew.
    const again = page.dataset.layout === 'regions' && page.dataset.state === 'ok';
    if (!foreign && btn.value === desired && (page.dataset.state === 'applying' || (page.dataset.state === 'ok' && !again))) {
      e.preventDefault();
      return;
    }
    if (armed === btn) return; // second click submits
    e.preventDefault();
    disarm();
    armed = btn;
    // Hold the button's width so the prompt doesn't move what's beside it.
    btn.style.minInlineSize = `${Math.ceil(btn.getBoundingClientRect().width)}px`;
    btn.classList.add('is-armed');
    // A relay chip or region row shows the prompt in its own label slot.
    const slot = btn.querySelector('[data-arm-text]');
    btn.dataset.label = (slot || btn).textContent;
    const reconnect = !foreign && btn.value === desired;
    (slot || btn).textContent = slot ? (reconnect ? 'reconnect?' : 'switch?') : 'Confirm';
    if (foreign && providerWarning) {
      // Said before the post: the whole exit changes provider.
      providerWarning.classList.add('is-armed');
      announce(`${providerWarning.textContent} Press again to switch to ${placeOf(btn.value)}. Escape cancels.`);
    } else {
      announce(reconnect ? `Press again to register ${placeOf(btn.value)} again. Escape cancels.` :
        `Press again to switch to ${placeOf(btn.value)}. Escape cancels.`);
    }
    btn.addEventListener('blur', disarm);
    armTimer = setTimeout(disarm, 8000);
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && armed) {
      disarm();
      announce('Switch cancelled.');
    } else if (e.key === '/' && document.activeElement !== filter) {
      e.preventDefault();
      filter?.focus();
    } else if (e.key === 'Escape' && document.activeElement === filter) {
      filter.value = '';
      filter.dispatchEvent(new Event('input'));
      filter.blur();
    }
  });

  // -- status: notes, progress and polling ------------------------------------

  const pill = page.querySelector('[data-state-pill]');
  const switchTimeout = Number(page.dataset.switchTimeout) || 60;
  const notes = page.querySelector('[data-notes]');
  let progress = null;

  function paintProgress() {
    if (!progress) return;
    const from = page.dataset.actual;
    const started = Date.parse(page.dataset.requested);
    const seconds = Number.isNaN(started) ? null : Math.max(0, Math.round((Date.now() - started) / 1000));
    const route = from && from !== desired ? `Leaving ${from} → ${desired}` : `Switching to ${desired}`;
    progress.firstChild.textContent = seconds === null ? route : `${route} · ${seconds} s`;
  }

  function paintNotes(state, message, next = '', moved = '', failover = '') {
    if (!notes) return;
    progress = null;
    const children = [];
    if (state === 'applying' && desired) {
      progress = document.createElement('p');
      progress.className = 'note';
      progress.append('');
      const hint = document.createElement('span');
      hint.className = 'subdue small';
      hint.textContent = ` ${TEXT.drop[kind]} ${TEXT.gives_up.replace('{s}', String(switchTimeout))}`;
      progress.append(document.createElement('br'), hint);
      children.push(progress);
    }
    if (message) {
      const note = document.createElement('p');
      note.className = 'note note-negative';
      note.textContent = message;
      if (state === 'failed' && !configured && relayInfo.has(desired)) {
        const retry = document.createElement('button');
        retry.type = 'submit';
        retry.name = 'server';
        retry.value = desired;
        retry.className = 'relay-switch';
        retry.dataset.retry = '';
        retry.setAttribute('form', 'select-form');
        retry.textContent = 'Retry';
        note.append(' ', retry);
      }
      if (next) {
        // When the applier checks or tries again by itself.
        const when = document.createElement('span');
        when.className = 'subdue small';
        when.dataset.next = '';
        when.textContent = next;
        note.append(document.createElement('br'), when);
      }
      children.push(note);
    }
    if (moved) {
      const note = document.createElement('p');
      note.className = 'note';
      note.dataset.moved = '';
      note.textContent = moved;
      children.push(note);
    }
    if (failover) {
      const note = document.createElement('p');
      note.className = 'note';
      note.dataset.failover = '';
      note.textContent = failover;
      children.push(note);
    }
    if (armed && notes.contains(armed)) return;
    if (notes.contains(document.activeElement)) return;
    notes.replaceChildren(...children);
    paintProgress();
  }

  // "checked 12 s ago": how old the applier's last verdict is, kept live.
  const checkedAgo = page.querySelector('[data-checked-ago]');
  function paintChecked() {
    if (!checkedAgo) return;
    const at = Date.parse(page.dataset.checked || '');
    checkedAgo.hidden = Number.isNaN(at);
    if (Number.isNaN(at)) return;
    const s = Math.max(0, Math.round((Date.now() - at) / 1000));
    checkedAgo.textContent = s < 5 ? 'checked just now' : s < 60 ? `checked ${s} s ago` :
      s < 3600 ? `checked ${Math.floor(s / 60)} min ago` : 'checked over an hour ago';
    checkedAgo.dateTime = page.dataset.checked;
  }
  paintChecked();

  setInterval(() => {
    if (document.visibilityState === 'hidden') return;
    if (page.dataset.state === 'applying') paintProgress();
    paintChecked();
  }, 1000);

  // -- current exit: who it is, kept in place as status changes -------------

  // A country is marked even while its servers aren't in the page.
  const countryOf = (host) => countries.find((d) => d.dataset.country === relayInfo.get(host)?.country);
  function markCurrent(from, to) {
    chipByHost.get(from)?.classList.remove('is-current');
    countryOf(from)?.classList.remove('is-current');
    chipByHost.get(to)?.classList.add('is-current');
    countryOf(to)?.classList.add('is-current');
  }

  function paintCurrent() {
    const host = shownServer();
    const info = relayInfo.get(host);
    const placeEl = page.querySelector('[data-current-place]');
    const flagEl = page.querySelector('[data-current-flag]');
    if (placeEl) {
      if (info) {
        const city = document.createElement('span');
        city.className = 'current-city';
        city.textContent = info.city;
        const country = document.createElement('span');
        country.className = 'current-country';
        const comma = document.createElement('span');
        comma.className = 'place-comma';
        comma.textContent = ', ';
        country.append(comma, info.country);
        placeEl.replaceChildren(city, country);
      } else {
        placeEl.textContent = host || 'Awaiting verified server';
      }
    }
    if (flagEl) flagEl.textContent = info ? info.flag || '🌐' : '';
    const hostEl = page.querySelector('[data-current-host]');
    if (hostEl) hostEl.textContent = host || '—';
    const details = page.querySelector('[data-current-details]');
    if (details) details.textContent = info?.details || '(unknown)';
    const ms = page.querySelector('[data-current-ms]');
    if (ms) {
      if (latency.has(host)) paintMs(ms, latency.get(host));
      else clearMs(ms);
    }
  }

  // The egress address, copied on request; only a verified one is offered.
  const copyIp = page.querySelector('[data-copy-ip]');
  function paintCopy() {
    if (!copyIp) return;
    const ip = page.querySelector('[data-current-ip]')?.textContent || '';
    copyIp.hidden = page.dataset.state !== 'ok' || !/^[0-9a-f.:]+$/i.test(ip);
  }
  copyIp?.addEventListener('click', async () => {
    const ip = page.querySelector('[data-current-ip]')?.textContent || '';
    try {
      await navigator.clipboard.writeText(ip);
      copyIp.textContent = 'Copied';
      announce('Egress address copied.');
    } catch {
      // No clipboard here (an iframe, an old browser): select it instead.
      const range = document.createRange();
      range.selectNodeContents(page.querySelector('[data-current-ip]'));
      getSelection()?.removeAllRanges();
      getSelection()?.addRange(range);
      copyIp.textContent = 'Selected';
    }
    setTimeout(() => { copyIp.textContent = 'Copy'; }, 1600);
  });
  paintCopy();

  // `view` is describe's answer, or the stand-in when the panel is unreachable.
  function paintStatus(view) {
    const { state } = view;
    if (pill) {
      pill.className = `pill pill-${state}`;
      pill.textContent = view.label;
    }
    page.dataset.state = state;
    const connectionLabel = page.querySelector('[data-connection-label]');
    if (connectionLabel) connectionLabel.textContent = view.connection;
    const line = page.querySelector('[data-provider-line]');
    if (line) line.textContent = providerLine(view.label, line.dataset.providerLabel || '', shownServer());
    if (state === 'applying') rememberSwitch(state);
    paintNotes(state, view.note, view.next, view.moved, view.failover);
    paintPin();
    paintCopy();
  }

  // -- the proxy view: read-only, painted from /api/status's `proxy` -----------

  const proxySection = page.querySelector('[data-proxy]');
  function paintProxy(proxy) {
    if (!proxySection) return;
    const view = describeProxy(proxy, TEXT);
    const pill = proxySection.querySelector('[data-proxy-pill]');
    if (pill) {
      pill.className = `pill pill-${view.state}`;
      pill.textContent = view.label;
    }
    const content = proxySection.querySelector('[data-proxy-state]');
    if (content) content.dataset.proxyState = view.state;
    const note = proxySection.querySelector('[data-proxy-note]');
    if (note) {
      note.className = view.state === 'refusing' ? 'note' : 'note note-negative';
      note.textContent = view.note;
      note.hidden = !view.note;
    }
    for (const el of proxySection.querySelectorAll('[data-proxy-f]')) {
      if (Object.hasOwn(view.fields, el.dataset.proxyF)) el.textContent = view.fields[el.dataset.proxyF];
    }
    const list = proxySection.querySelector('[data-proxy-benched]');
    if (list) {
      list.replaceChildren(...view.benched.map((b) => {
        const li = document.createElement('li');
        for (const [cls, value] of [['bench-server', b.server], ['bench-until subdue', b.until], ['bench-reason', b.reason]]) {
          const span = document.createElement('span');
          span.className = cls;
          span.textContent = value;
          li.append(span);
        }
        return li;
      }));
    }
    const block = proxySection.querySelector('[data-proxy-benched-block]');
    if (block) block.hidden = view.benched.length === 0;
    const more = proxySection.querySelector('[data-proxy-more]');
    if (more) {
      more.textContent = view.more;
      more.hidden = !view.more;
    }
  }
  const proxyUnavailable = () => ({ state: 'unknown', label: TEXT.proxy.unavailable, reasons: [] });

  // A server switched to elsewhere may be in a country this page hasn't
  // fetched: one latency request says where it is (and how fast). Each name
  // is asked about once.
  const lookedUp = new Set();
  function lookUp(host) {
    if (!host || relayInfo.has(host) || lookedUp.has(host) || !HOST_RE.test(host)) return;
    lookedUp.add(host);
    measure({ hosts: host }).then(() => {
      // Its country, unknown when the switch was painted.
      if (host === desired) markCurrent('', host);
      paintCurrent();
      paintPin();
    }).catch(() => {});
  }

  let polling = false;
  async function pollStatus() {
    if (polling) return 30000;
    polling = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    let data;
    try {
      const res = await fetch(`/api/status?${withExit()}`, { cache: 'no-store', signal: controller.signal });
      // The session ended: reloading leads to sign-in, or to the embed's link.
      if (res.status === 401) {
        location.reload();
        return 0;
      }
      if (!res.ok) throw new Error('status unavailable');
      data = await res.json();
      if (!data.verdict || !['ok', 'failed', 'applying', 'unknown'].includes(data.verdict.state)) {
        throw new Error('invalid status');
      }
    } catch {
      paintStatus({ state: 'unknown', label: 'status unavailable', connection: TEXT.connection[kind].unknown,
        note: TEXT.unreachable, next: '' });
      paintProxy(proxyUnavailable());
      const ip = page.querySelector('[data-current-ip]');
      if (ip) ip.textContent = '—';
      return 30000;
    } finally {
      clearTimeout(timeout);
      polling = false;
    }
    // Another lock or another kind is another page: the server renders it.
    if ((data.verdict.configured_server || '') !== configured || data.verdict.kind !== kind) {
      location.reload();
      return 0;
    }
    // A multi-provider exit on another provider is another page too: the
    // server renders its catalogue, its colours and its fields (shownProvider
    // in server.go). Only a provider of the exit's counts.
    if (shownProviderAtLoad && !configured) {
      const record = data.result || {};
      const now = (data.verdict.state === 'applying' && data.desired?.provider) || record.provider || '';
      if (now && now !== shownProviderAtLoad && providerTabs.has(now)) {
        location.reload();
        return 0;
      }
    }
    const want = configured || data.desired?.server || '';
    const request = data.desired?.request_id || '';
    const result = data.result || {};
    const view = describe(data, TEXT);
    const { state } = view;
    const actual = result.server || '';
    const previousState = page.dataset.state;
    // Read-only pages have no relay chips to paint location details from.
    // Reload on a server/presentation change to get the applier's catalogue;
    // ordinary health and egress updates still happen in place.
    if (configured && (actual !== page.dataset.actual ||
        (state === 'applying') !== (previousState === 'applying'))) {
      location.reload();
      return 0;
    }
    // Who the exit is, as of this answer. A change (a switch finishing, one
    // started elsewhere, gluetun putting a server back) is painted in place.
    const moved = want !== desired || actual !== page.dataset.actual ||
      (state === 'applying') !== (previousState === 'applying');
    // Listing another provider's servers, the page has no chip to paint the
    // exit's own server from: the server renders the change.
    if (foreign && moved) {
      location.reload();
      return 0;
    }
    // A server list that arrived or changed since the page was rendered (the
    // exit started after it, or downloaded a new one): fetch it in place.
    if (!configured && catalogueChanged(page.dataset.catalogue, data)) refreshList();
    paintProxy(data.proxy && typeof data.proxy === 'object' ? data.proxy : proxyUnavailable());
    page.dataset.checked = result.checked_at || '';
    paintChecked();
    for (const el of page.querySelectorAll('[data-f]')) {
      if (Object.hasOwn(view.fields, el.dataset.f)) el.textContent = view.fields[el.dataset.f];
    }
    const checks = new Map(view.checks.map((c) => [c.name, c]));
    for (const el of page.querySelectorAll('[data-check]')) {
      const check = checks.get(el.dataset.check);
      if (!check) continue;
      el.textContent = check.text;
      el.dataset.checkState = check.state;
    }
    const ip = page.querySelector('[data-current-ip]');
    if (ip) ip.textContent = view.ip;
    const tierNote = page.querySelector('[data-tier-note]');
    if (tierNote) tierNote.hidden = !view.tunnel_only;
    const requested = page.querySelector('[data-requested-at]');
    if (requested) requested.textContent = data.desired?.requested_at || '';
    const update = () => {
      if (want !== desired) {
        markCurrent(desired, want);
        desired = want;
        page.dataset.desired = want;
      }
      page.dataset.request = request;
      page.dataset.requested = data.desired?.requested_at || '';
      page.dataset.actual = actual;
      paintStatus(view);
      if (!configured && !foreign) {
        paintCurrent();
        lookUp(shownServer());
      }
      if (previousState === 'applying' && state !== 'applying') {
        // The success moment, only for the request this tab saw applying.
        rememberSwitch(state);
        noteRecent();
      }
      renderFastest();
      renderSaved();
    };
    if (moved) transition(update);
    else update();
    return state === 'applying' ? 2000 : 30000;
  }

  // -- the server list, replaced when the exit's catalogue changes ------------
  // The page renders the list it had (empty, if the exit hadn't downloaded
  // one yet). When /api/status names another, the page fetches itself again
  // and swaps in the new list, keeping the search text and filters, the
  // countries the viewer had open and the focused server or country.

  // Where focus was in the list: a server, or a country's summary.
  function focusKey(el) {
    const chip = el.closest('.relay');
    const country = el.closest('.country');
    if (!chip && !country) return null;
    return { host: chip?.dataset.host || '', country: country?.dataset.country || '' };
  }

  function restoreFocus(key) {
    if (!key) return;
    const summary = countries.find((d) => d.dataset.country === key.country)?.querySelector('summary');
    const target = (key.host && chipByHost.get(key.host)) || summary;
    target?.focus({ preventScroll: true });
  }

  let refreshing = false;
  async function refreshList() {
    const old = page.querySelector('[data-locations]');
    // An armed switch keeps its list; the next status answer tries again.
    if (refreshing || !old || (armed && old.contains(armed))) return;
    refreshing = true;
    try {
      const res = await fetch(location.pathname + location.search, { cache: 'no-store' });
      if (!res.ok) return;
      const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
      const freshPage = doc.querySelector('.page');
      const fresh = doc.querySelector('[data-locations]');
      // A sign-in page, or another exit's page: not this list.
      if (!freshPage || !fresh || (freshPage.dataset.exit || '') !== exitId) return;
      if (armed && old.contains(armed)) return;
      const hadList = chips.length > 0 || countries.length > 0;
      const previousOpen = new Set(countries.filter((d) => d.open).map((d) => d.dataset.country));
      const wasInitial = new Set(Array.from(initiallyOpen, (d) => d.dataset.country));
      const focused = old.contains(document.activeElement) ? focusKey(document.activeElement) : null;
      old.replaceWith(document.importNode(fresh, true));
      for (const selector of ['[data-locations-count]', '[data-relay-list]']) {
        const here = page.querySelector(selector);
        const there = doc.querySelector(selector);
        if (here && there) here.textContent = there.textContent;
      }
      page.dataset.catalogue = freshPage.dataset.catalogue || '';
      page.dataset.places = freshPage.dataset.places || '';
      forgetServers(relayInfo, latency, lookedUp);
      for (const el of page.querySelectorAll('[data-current-ms]')) clearMs(el);
      learnPage(freshPage);
      indexList();
      countryMeasured.clear();
      countryLoads.clear();
      const open = openAfterRefresh(countries.map((d) => ({ name: d.dataset.country, open: d.open })), previousOpen, hadList);
      initiallyOpen = new Set(countries.filter((d) => (hadList ? wasInitial.has(d.dataset.country) : d.open)));
      // The search and filters as they stand; with no search text, the
      // countries open as the viewer left them.
      applyFilter();
      if (!filter || !filter.value.trim()) {
        for (const d of countries) d.open = open.has(d.dataset.country);
      }
      // The open countries' servers, so focus can go back to one of them.
      await Promise.all(countries.filter((d) => d.open).map((d) => loadCountry(d).catch(() => {})));
      paint();
      paintPin();
      if (!foreign) paintCurrent();
      restoreFocus(focused);
      // The new list's places and the saved servers, timed again; the sweep
      // then times the open countries' servers.
      sweep(false);
    } catch {
      // The next status answer tries again: data-catalogue is unchanged.
    } finally {
      refreshing = false;
    }
  }

  // -- exit tabs: every exit's state, kept current ----------------------------

  const tabs = new Map(Array.from(page.querySelectorAll('.exit-tab'), (t) => [t.dataset.exit, t]));
  const TAB_STATES = ['ok', 'failed', 'applying', 'unknown'];

  // tabPlace in render.go says the same: "backup" beside the place while the
  // exit runs an automatic failover's backup.
  function paintTab(tab, state, status, place, backup = false) {
    tab.querySelector('[data-exit-dot]').className = `exit-dot dot-${state}`;
    tab.querySelector('[data-exit-status]').textContent = status;
    const tag = TEXT && TEXT.failover ? TEXT.failover.tag : 'backup';
    tab.querySelector('[data-exit-place]').textContent = !backup ? place : place ? `${place} · ${tag}` : tag;
  }

  // -- the circuit under the tabs ----------------------------------------------
  // Only the bottom row of tabs reaches the line: a stem from a row above
  // would cross the tabs under it. Without this script every tab has one.

  const yard = page.querySelector('.exit-tabs');
  const FROM_KEY = 'switchyard-from';

  function markRows() {
    const list = Array.from(tabs.values());
    const bottom = Math.max(...list.map((t) => t.offsetTop));
    for (const t of list) t.classList.toggle('on-wire', t.offsetTop === bottom);
    yard.classList.toggle('has-rows', list.some((t) => t.offsetTop !== bottom));
  }

  // A switch of exit sends a pulse along the line, in the new exit's colour,
  // from the node of the exit you left to the one you chose.
  function pulseFrom(fromID) {
    const from = tabs.get(fromID);
    const to = page.querySelector('.exit-tab.is-selected');
    if (!from || !to || from === to || lessMotion?.matches) return;
    if (!from.classList.contains('on-wire') || !to.classList.contains('on-wire')) return;
    const centre = (t) => t.offsetLeft + t.offsetWidth / 2;
    const a = centre(from), b = centre(to);
    const pulse = document.createElement('span');
    pulse.className = 'wire-pulse' + (b < a ? ' is-leftward' : '');
    pulse.setAttribute('aria-hidden', 'true');
    pulse.style.left = `${Math.min(a, b)}px`;
    pulse.style.width = `${Math.abs(b - a)}px`;
    pulse.style.setProperty('--pulse-color', getComputedStyle(to).getPropertyValue('--exit-accent'));
    pulse.style.setProperty('--pulse-from', b < a ? 'right' : 'left');
    pulse.addEventListener('animationend', () => pulse.remove());
    yard.append(pulse);
  }

  if (yard && tabs.size) {
    markRows();
    if (typeof ResizeObserver === 'function') new ResizeObserver(markRows).observe(yard);
    let fromID = null;
    try {
      fromID = sessionStorage.getItem(FROM_KEY);
      sessionStorage.removeItem(FROM_KEY);
    } catch {
      // Storage refused: no pulse, nothing else changes.
    }
    const current = page.querySelector('.exit-tab.is-selected')?.dataset.exit;
    for (const t of tabs.values()) {
      t.addEventListener('click', () => {
        try { if (current) sessionStorage.setItem(FROM_KEY, current); } catch { /* no pulse */ }
      });
    }
    if (fromID) pulseFrom(fromID);
  }

  async function pollExits() {
    if (!tabs.size) return;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    const seen = new Set();
    try {
      const res = await fetch('/api/exits', { cache: 'no-store', signal: controller.signal });
      if (!res.ok) throw new Error('exits unavailable');
      const data = await res.json();
      for (const summary of Array.isArray(data.exits) ? data.exits : []) {
        const tab = tabs.get(summary.id);
        if (!tab || !TAB_STATES.includes(summary.state)) continue;
        paintTab(tab, summary.state, String(summary.status || ''), String(summary.place || ''), summary.backup === true);
        seen.add(summary.id);
      }
    } catch {
      // Handled below: a tab that was not refreshed cannot claim a state.
    } finally {
      clearTimeout(timeout);
    }
    // No stale green: an exit missing from a valid answer, or every exit when
    // the panel did not answer, shows as unknown until a refresh succeeds.
    for (const [id, tab] of tabs) {
      if (!seen.has(id)) paintTab(tab, 'unknown', 'status unavailable', '');
    }
  }

  // Nothing is polled while the page is hidden (a background tab, a
  // dashboard on another screen, a home-screen app put away). On becoming
  // visible it catches up at once: a home-screen app resumes without
  // reloading and has no pull-to-refresh.
  const timers = { set: (fn, ms) => setTimeout(fn, ms), clear: (id) => clearTimeout(id) };
  const hidden = () => document.visibilityState === 'hidden';
  const statusPoller = makePoller(pollStatus, timers, hidden);
  statusPoller.start(page.dataset.state === 'applying' ? 2000 : 30000);
  const exitsPoller = tabs.size ? makePoller(async () => { await pollExits(); return 15000; }, timers, hidden) : null;
  exitsPoller?.start(15000);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible') return;
    statusPoller.resume();
    exitsPoller?.resume();
  });

  if (page.dataset.state === 'applying') paintNotes('applying', '');
  paintPin();
  renderSaved();

  // Lazily: nothing is probed until someone actually has the page open.
  sweep(false);
})();
