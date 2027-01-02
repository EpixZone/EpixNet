// Run: node --test ui/tests/loading-progress.test.cjs
// Run production loading methods with a deterministic clock, without node/network startup.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const source = fs.readFileSync(path.join(__dirname, '../media/all.js'), 'utf8');
function method(name) {
  const start = source.indexOf(`Wrapper.prototype.${name} = function`);
  if (start < 0) return '';
  const end = source.indexOf('\n    };', start);
  return source.slice(start, end + 7);
}
function fixture() {
  let now = 1000000, next = 0, reloaded = 0;
  const timers = new Map(), elements = new Map();
  function $(key) {
    if (key && typeof key === 'object') return key;
    if (!elements.has(key)) {
      const node = {
        0: { offsetWidth: 0 }, length: 1, values: {}, events: {},
        find(selector) { return $(key + ' ' + selector); },
        text(value) { if (value === undefined) return this.values.text || ''; this.values.text = value; return this; },
        attr(name, value) { if (value === undefined) return this.values[name]; this.values[name] = value; return this; },
        prop(name, value) { return this.attr(name, value); },
        on(name, fn) { this.events[name] = fn; return this; },
        toggleClass() { return this; }, addClass() { return this; }, removeClass() { return this; },
        addClassLater() { return this; }, append() { return this; },
        css(key, value) { if (typeof key === 'object') Object.assign(this.values, key); else this.values[key] = value; return this; },
        hideLater() { return this; },
        appendTo() { return this; }, insertBefore() { return this; }, remove() { return this; },
        hide() { return this; }, show() { return this; }, removeLater() { return this; },
      };
      elements.set(key, node);
    }
    return elements.get(key);
  }
  $.extend = Object.assign;
  const innerDocument = { documentElement: { dataset: {} }, location: { href: 'https://test.epix/index.html' }, readyState: 'complete' };
  const inner = { document: innerDocument, location: innerDocument.location };
  const context = vm.createContext({
    window: { show_loadingscreen: false, resolving_host: '', file_inner_path: 'index.html',
      location: { reload() { reloaded++; } }, document: {}, },
    document: { getElementById: () => ({ contentWindow: inner, getAttribute: (name) => name === 'src' ? innerDocument.location.href : name === 'sandbox' ? 'allow-scripts' : null }) },
    $, console, Date: { now: () => now },
    setTimeout(fn, delay) { const id = ++next; timers.set(id, { fn, at: now + delay }); return id; },
    clearTimeout(id) { timers.delete(id); },
    setInterval(fn, delay) { const id = ++next; timers.set(id, { fn, at: now + delay, interval: delay }); return id; },
    clearInterval(id) { timers.delete(id); },
    RateLimit(delay, fn) { fn(); },
  });
  const loading = source.slice(source.indexOf('/* ---- Loading.coffee ---- */'), source.indexOf('/* ---- Notifications.coffee ---- */'));
  vm.runInContext(loading + '\nvar Wrapper=function(){};\n' + ['setXiteInfo', 'updateProgress', 'dismissLoadingScreen', 'onPageLoad', 'reloadXiteInfo', 'startResolvePoll', 'pollResolveStatus', 'setResolveStatus', 'newInnerDocument', 'innerIsReady', 'probeInner', 'announceWebsocket', 'canPickFile', 'xitePickerMode', 'clearIframeReload', 'loadingDocumentReady', 'setInnerLoadState', 'expectedInnerOrigin', 'onMessageInner', 'handleMessage', 'onOpenWebsocket', 'handleMessageWebsocket'].map(method).join('\n'), context);
  const wrapper = Object.assign(Object.create(context.Wrapper.prototype), {
    xite_info: null, inner, inner_loaded: false, inner_ready: false,
    event_xite_info: { resolve() {} }, log() {}, reloadXiteInfo() {},
    sendInner() {}, pollNotificationCount() {}, setAnnouncerInfo() {}, ws: { connected: true, ws: { readyState: 1 }, cmd() {} },
  });
  const load = new context.window.Loading(wrapper);
  wrapper.loading = load; load.screen_visible = true; context.window.show_loadingscreen = true;
  const stages = [], lines = [];
  load.renderStage = (label, detail, next, error) => stages.push({ label, detail, error });
  load.printLine = (text) => { lines.push(text); return $('log-line'); };
  load.hideScreen = () => { load.screen_visible = false; };
  return { context, wrapper, load, stages, lines, innerDocument, renderedHTML: () => [...elements.keys()].filter(k => k.startsWith('<')).join(''), reloaded: () => reloaded,
    advance(ms) {
      const end = now + ms;
      while (true) {
        const due = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
        if (!due) break;
        const [id, t] = due; now = t.at;
        if (t.interval) t.at += t.interval; else timers.delete(id);
        t.fn();
      }
      now = end;
    },
  };
}
function info(event, extra = {}) {
  return { address: 'test.epix', content: {}, settings: { size: 100, permissions: [] },
    size_limit: 10, started_task_num: 4, tasks: 2, bad_files: 2, peers: 1,
    event, ...extra };
}

function faviconFixture(origin, root, initial) {
  const { context, wrapper } = fixture();
  Object.assign(context.window, { address: 'test.epix', xite_root: root, location: new URL(origin + root + 'docs/start.html') });
  context.URL = URL;
  const links = [], writes = [];
  function icon(href) {
    return { rel: 'icon', get href() { return href; }, set href(value) { writes.push(value); href = value; } };
  }
  if (initial) links.push(icon(initial));
  context.document = {
    head: { appendChild(link) { links.push(link); } },
    querySelector: () => links[0],
    createElement: tag => tag === 'link' ? icon() : {
      getContext: () => ({ beginPath() {}, arc() {}, fill() {}, fillText() {} }),
      toDataURL: () => 'data:image/png,badge',
    },
  };
  vm.runInContext(['setXiteFavicon', 'applyFaviconBadge'].map(method).join('\n'), context);
  function publish(favicon, address = 'test.epix') {
    wrapper.handleMessageWebsocket({ cmd: 'setSiteInfo', params: info(null, { address, content: { favicon } }) });
  }
  return { links, writes, publish, wrapper };
}

test('late favicon uses the wrapper root once, including on deep links', () => {
  for (const [origin, root] of [['https://test.epix', '/'], ['http://127.0.0.1:42222', '/test.epix/']]) {
    const f = faviconFixture(origin, root);
    f.publish();
    assert.equal(f.links.length, 0);
    f.publish('img/FLAC.png');
    f.publish('img/FLAC.png');
    f.publish('ignored.png', 'other.epix');
    f.publish();
    assert.deepEqual(f.writes, [origin + root + 'img/FLAC.png']);
    assert.equal(f.links.length, 1);
  }
});

test('cached icons survive repeated, invalid and out-of-scope hints', () => {
  const f = faviconFixture('http://localhost', '/test.epix/', 'http://localhost/test.epix/icon.png');
  for (const hint of ['icon.png', null, '  ', {}, ['x'], '//other.epix/i', 'https://example.org/icon.png',
    '../other.epix/icon.png', '%2e%2e/Config', '..\\Config']) f.publish(hint);
  f.wrapper.setXiteInfo(info(null, { address: 'other.epix', content: { favicon: 'other.png' } }));
  assert.deepEqual(f.writes, []);
  f.wrapper.setXiteInfo(info(null, { content: { favicon: 'updated.png' } }));
  assert.deepEqual(f.writes, ['http://localhost/test.epix/updated.png']);
  assert.equal(f.links.length, 1);
});

test('clearing an unread badge restores a favicon received while the badge was visible', () => {
  const f = faviconFixture('https://test.epix', '/');
  f.wrapper.notif_count = 3;
  f.wrapper.applyFaviconBadge();
  f.publish('img/FLAC.png');
  assert.deepEqual(f.writes, ['data:image/png,badge']);
  f.wrapper.notif_count = 0;
  f.wrapper.applyFaviconBadge();
  assert.equal(f.links.length, 1);
  assert.equal(f.links[0].href, 'https://test.epix/img/FLAC.png');
});

test('background post sync reaches the open page without a download notification', () => {
  const f = fixture();
  f.context.window.address = 'test.epix';
  f.context.window.show_loadingscreen = false;
  f.load.screen_visible = false;
  f.wrapper.xite_info = info(null);
  const notices = [], received = [];
  f.wrapper.notifications = { add: (...args) => notices.push(args) };
  f.wrapper.sendInner = message => received.push(message.params.event);
  for (const event of ['file_added', 'file_done']) {
    f.wrapper.handleMessageWebsocket({
      cmd: 'setSiteInfo', params: info([event, 'data/users/author.epix/post.json']),
    });
    assert.deepEqual(notices, []);
  }
  assert.deepEqual(received, [
    ['file_added', 'data/users/author.epix/post.json'],
    ['file_done', 'data/users/author.epix/post.json'],
  ]);
  f.wrapper.handleMessageWebsocket({ cmd: 'setSiteInfo', params: info(['file_done', 'index.html']) });
  assert.equal(notices[0][0], 'modified', 'an updated page still offers a reload');
});

test('full file count waits for registration without claiming a peer outage or opening early', () => {
  for (const status of [
    { state: 'downloading' }, { state: 'waiting' },
    { state: 'waiting', reason: 'tor_bootstrapping' },
  ]) {
    const f = fixture();
    f.wrapper.setXiteInfo(info(null, {
      started_task_num: 84, tasks: 0, bad_files: 0, clone_status: { ...status, attempt: 1 },
    }));
    assert.equal(f.stages.at(-1).label, 'Finishing the download');
    assert.equal(f.load.screen_visible, true);
    assert.equal(f.reloaded(), 0);
    f.load.showCloneStatus({ state: 'waiting', attempt: 1, reason: 'content_unverified', next_retry_at: 1010 });
    assert.match(f.stages.at(-1).detail, /verify/);
    assert.match(f.context.$('.loading-retry-note').text(), /10s/);
    f.load.showCloneStatus({ state: 'complete', attempt: 2 });
    assert.equal(f.stages.at(-1).label, 'Opening your xite');
  }
});

test('verified completion closes the counter if the last worker snapshot was missing', () => {
  const f = fixture();
  f.load.setTransfer(84, 85, 1);
  f.load.showCloneStatus({ state: 'waiting', attempt: 1, reason: 'files_unavailable' });
  assert.equal(f.context.$('.transfer-count').text(), '84 of 85 files');
  f.load.showCloneStatus({ state: 'complete', attempt: 2 });
  assert.equal(f.context.$('.transfer-count').text(), '85 of 85 files');
  assert.equal(f.context.$('.transfer-track').attr('aria-valuenow'), 85);
  assert.equal(f.context.$('.transfer-peers').text(), 'Ready to open');
  assert.equal(f.stages.at(-1).label, 'Opening your xite');
});

test('a private clone can wait for either route and resume on I2P', () => {
  const f = fixture();
  f.load.showCloneStatus({ state: 'waiting', reason: 'private_bootstrapping', attempt: 1 });
  assert.equal(f.stages.at(-1).label, 'Connecting privately');
  f.load.showCloneStatus({ state: 'discovering', attempt: 1 });
  assert.equal(f.load.tor_waiting, false);
  f.load.showCloneStatus({ state: 'waiting', reason: 'private_unavailable', attempt: 1 });
  assert.match(f.stages.at(-1).detail, /private route/);
  assert.equal(f.load.tor_waiting, false);
});

test('a Tor bootstrap snapshot keeps the connection stage during a partial transfer', () => {
  const f = fixture();
  f.load.setTransfer(2, 84, 0);
  f.load.showCloneStatus({ state: 'waiting', reason: 'tor_bootstrapping', attempt: 1 });
  assert.equal(f.stages.at(-1).label, 'Connecting to Tor');
});

test('blank manifest titles preserve the wrapper title on load and siteInfo updates', () => {
  for (const title of ['', '  ', 'My xite']) {
    for (const update of ['onPageLoad', 'reloadXiteInfo', 'file_done']) {
      const f = fixture();
      f.context.window.document.title = 'test.epix - EpixNet';
      const snapshot = info(null, { content: { title } });
      f.wrapper.xite_info = snapshot;
      f.wrapper.ws.cmd = (cmd, params, callback) => callback(snapshot);
      if (update === 'file_done') {
        f.wrapper.setXiteInfo({ ...snapshot, event: ['file_done', 'index.html'] });
      } else {
        f.context.Wrapper.prototype[update].call(f.wrapper);
      }
      assert.equal(f.context.window.document.title,
        title.trim() ? 'My xite - EpixNet' : 'test.epix - EpixNet', `${update}: ${JSON.stringify(title)}`);
    }
  }
});

test('a slow discovery round does not diagnose a connection problem after 30 seconds', () => {
  const f = fixture(); f.load.startWatchdog(); f.advance(30000);
  const status = f.stages.at(-1);
  assert.ok(status, 'keep the user informed during a long search');
  assert.doesNotMatch(status.detail, /check your connection/i);
  assert.match(status.detail, /rare|less.common|longer|still/i);
});

test('stalled downloads keep receiving gentle updates after a peer was discovered', () => {
  const f = fixture(); f.load.setStage(1, 'A peer found'); f.load.noteProgress();
  f.advance(45000);
  assert.ok(f.stages.length > 1, 'progress must not permanently disable stalled-load feedback');
});

test('discovery failure does not claim no one is sharing the xite', () => {
  const f = fixture();
  assert.doesNotMatch(f.load.failureText('no_peers'), /no one is sharing|nobody is sharing/i);
});

test('Tor failure does not rule out other routes or invent a retry schedule', () => {
  const f = fixture();
  const detail = f.load.failureText('no_peers', 'Failed');
  assert.match(detail, /less common xites can take longer/i);
  assert.match(detail, /Tor/i);
  assert.doesNotMatch(detail, /only xites.*regular internet|every \d+ seconds/i);
});

test('name lookup Tor recovery does not advertise an unsupported retry interval', () => {
  const f = fixture();
  f.context.window.resolving_host = 'unseeded.epix';
  f.load.showResolveStatus({ state: 'failed', reason: 'tor_required', tor_status: 'Failed' });
  assert.match(f.stages.at(-1).detail, /Tor/i);
  assert.doesNotMatch(f.stages.at(-1).detail, /every \d+ seconds/i);
});

test('waiting, paused, and quiet loading states never ask the user to retry', () => {
  for (const state of ['waiting', 'paused']) {
    const f = fixture();
    f.load.showCloneStatus({ state, attempt: 2, reason: 'no_peers', next_retry_at: 1008 });
    assert.doesNotMatch(f.renderedHTML(), /button-retry|Retry now/i, state);
  }
  const f = fixture(); f.load.startWatchdog(); f.advance(30000);
  assert.doesNotMatch(f.renderedHTML(), /button-retry|Retry now/i, 'quiet search');
});

test('an offline_policy snapshot explains the setting that pauses automatic downloads', () => {
  const f = fixture();
  f.wrapper.setXiteInfo(info(['clone_status', 'paused'], {
    clone_status: { state: 'paused', attempt: 2, reason: 'offline_policy', next_retry_at: null },
  }));
  assert.equal(f.stages.at(-1).label, 'Offline mode');
  assert.match(f.stages.at(-1).detail, /offline mode/i);
  assert.match(f.context.$('.loading-retry-note').text(), /turn off offline mode in connection settings/i);
  assert.doesNotMatch(f.context.$('.loading-retry-note').text(), /automatically when a route/i);
  assert.doesNotMatch(f.renderedHTML(), /button-retry|Retry now/i);
  assert.equal(f.load.screen_visible, true);
});

test('lookup recovery explains automatic retries without rendering a retry button', () => {
  for (const status of [
    { state: 'waiting_network' },
    { state: 'failed', reason: 'not_found' },
    { state: 'failed', reason: 'tor_required', tor_status: 'Failed' },
    { state: 'resolving', reason: 'rpc_error', attempts: 3 },
  ]) {
    const f = fixture(); f.context.window.resolving_host = 'rare.epix';
    f.load.showResolveStatus(status);
    assert.doesNotMatch(f.renderedHTML(), /button-retry|Retry now/i, status.reason || status.state);
    assert.match(f.stages.at(-1).detail, /automatically|keep checking|continue when/i);
  }
});

// The node's resolveStatus answer while it cannot verify the name registry.
function trustStatus(extra = {}) {
  return { state: 'establishing_trust', reason: null, trust: 'establishing', trust_cause: null, clock: null,
    clock_offset_secs: null, clock_offset_floor: false, sources_reachable: null, sources_total: null, detail: null,
    attempts: 1, ...extra };
}
function trustWait(extra) {
  const f = fixture(); f.context.window.resolving_host = 'fresh.epix';
  f.wrapper.setResolveStatus(trustStatus(extra));
  return f;
}
const TRUST_DEFAULT = 'This can take a few minutes the first time. EpixNet will continue automatically.';
const LOOKUP_NOTE = 'The page opens automatically when the name is found.';

test('a slow clock is named with a rounded offset and the setting that fixes it', () => {
  const f = trustWait({ trust_cause: 'clock', clock: 'slow', clock_offset_secs: -180, sources_reachable: 1, sources_total: 4 });
  const stage = f.stages.at(-1);
  assert.equal(stage.label, "Check this device's clock");
  assert.match(stage.detail, /^This device's clock looks about 3 minutes slow\./);
  assert.match(stage.detail, /can only be checked when the date and time are right/);
  assert.match(stage.detail, /continues by itself once the clock is corrected/);
  assert.doesNotMatch(stage.detail, /Reached|has paused/, 'the clock outranks the server count');
  assert.equal(stage.error, false);
  assert.match(f.context.$('.loading-retry-note').text(), /turn on automatic date and time/i);
  // The node keeps retrying, so this is not a paused state.
  assert.equal(f.context.$('.loading-retry-status').attr('data-state'), 'discovering');
  assert.equal(f.context.$('.loading-auto-label').text(), 'Automatic lookup is on');
  assert.doesNotMatch(f.renderedHTML(), /button-retry|Retry now/i);
});

test('a fast clock is never stated as fact, because a paused chain looks the same', () => {
  const f = trustWait({ trust: 'anchored', reason: 'trust_unavailable', clock: 'fast', clock_offset_secs: 7300 });
  const stage = f.stages.at(-1);
  assert.equal(stage.label, "Check this device's clock");
  assert.match(stage.detail, /^The newest registry data is about 2 hours old by this device's clock, which is more than EpixNet allows\./);
  assert.match(stage.detail, /Either the clock is fast or the Epix network has paused\./);
  // Two hours is a time zone step. A device on the wrong zone shows the
  // right date and time, so the zone is named among the things to check.
  assert.match(stage.detail, /If the date, time and time zone are right there is nothing to do\. EpixNet keeps checking\.$/);
  assert.doesNotMatch(stage.detail, /clock looks |^This device's clock/, 'a fast clock is never stated as fact');
  assert.equal(f.context.$('.loading-retry-note').text(),
    'If the clock is wrong, check the time zone and turn on automatic date and time in the system settings.');
  const drifted = trustWait({ trust: 'anchored', reason: 'trust_unavailable', clock: 'fast', clock_offset_secs: 6300 });
  assert.match(drifted.stages.at(-1).detail,
    /If the date and time are right there is nothing to do\. EpixNet keeps checking\.$/);
  assert.equal(drifted.context.$('.loading-retry-note').text(),
    'If the clock is wrong, turn on automatic date and time in the system settings.',
    'an offset between two hour steps is not a time zone');
});

// Issue #915: a clock one hour slow showed the right local time, so "turn on
// automatic date and time" did not tell its owner what to look at.
const ZONE_NOTE = 'Check the time zone and turn on automatic date and time in the system settings. ' +
    'If the time shown is then wrong, change the time zone, not the time.';
test('a slow clock on an hour step points at the time zone', () => {
  const ZONE = 'A gap this close to a whole or half hour usually means the time zone is set wrong, ' +
    'even when the time shown looks right. ';
  // A slow clock reads a little under the step: the newest block is up to
  // a minute old.
  for (const [seconds, size] of [[-3600, 'about 60 minutes'], [-3541, 'about 59 minutes'], [-1800, 'about 30 minutes'],
    [-5370, 'about 90 minutes'], [-19770, 'about 5.5 hours'], [-82800, 'about 23 hours']]) {
    const f = trustWait({ trust_cause: 'clock', clock: 'slow', clock_offset_secs: seconds });
    const stage = f.stages.at(-1);
    assert.equal(stage.label, "Check this device's clock");
    assert.equal(stage.detail, "This device's clock looks " + size + ' slow. ' + ZONE +
      'The name registry can only be checked when the date and time are right. ' +
      'EpixNet continues by itself once the clock is corrected.', String(seconds));
    assert.equal(f.context.$('.loading-retry-note').text(), ZONE_NOTE, String(seconds));
  }
  // Between two steps, on a 45-minute step, a whole day (a wrong date, with
  // or without a minute of lag) or more.
  for (const seconds of [-180, -600, -1000, -2700, -84600, -86340, -86400, -93600, -97200, undefined]) {
    const f = trustWait({ trust_cause: 'clock', clock: 'slow', clock_offset_secs: seconds });
    assert.doesNotMatch(f.stages.at(-1).detail, /time zone/, String(seconds));
    assert.equal(f.context.$('.loading-retry-note').text(),
      'Turn on automatic date and time in the system settings.', String(seconds));
  }
});

test('only an offset within three minutes of a whole or half hour looks like a time zone', () => {
  const f = fixture(), zone = seconds => f.load.clockOffsetLooksLikeTimeZone(seconds);
  for (const [seconds, expected] of [[0, false], [180, false], [1619, false], [1620, true], [1800, true],
    [1980, true], [1981, false], [2700, false], [3419, false], [3420, true], [3600, true], [-3600, true],
    [3780, true], [3781, false], [45000, true], [45900, false], [82800, true], [-82800, true], [82980, true],
    [82981, false], [84600, false], [86220, false], [86340, false], [86400, false], [-86400, false],
    [93600, false], [172800, false]]) {
    assert.equal(zone(seconds), expected, String(seconds));
  }
  for (const missing of [null, undefined, NaN, Infinity, -Infinity, '3600', true, {}]) {
    assert.equal(zone(missing), false);
  }
});

// A node that followed the chain a moment ago and then saw its clock go back
// can only say how far its stored pin is ahead. The real gap is that plus the
// pin's age, so the size is a floor and no time zone is read into it.
test('a slow clock measured against the stored pin is shown as a lower bound', () => {
  const PLAIN = 'The name registry can only be checked when the date and time are right. ' +
    'EpixNet continues by itself once the clock is corrected.';
  for (const [seconds, size] of [[-3000, 'at least 50 minutes'], [-2999, 'at least 49 minutes'],
    [-3600, 'at least 60 minutes'], [-100, 'at least a minute'], [-19770, 'at least 5 hours']]) {
    const f = trustWait({ trust_cause: 'clock', clock: 'slow', clock_offset_secs: seconds, clock_offset_floor: true });
    assert.equal(f.stages.at(-1).detail, "This device's clock looks " + size + ' slow. ' + PLAIN, String(seconds));
    assert.equal(f.context.$('.loading-retry-note').text(),
      'Turn on automatic date and time in the system settings.', String(seconds));
  }
  // Only the node's own true marks a floor, and only for a slow clock.
  for (const floor of ['true', 1, null, undefined]) {
    const f = trustWait({ trust_cause: 'clock', clock: 'slow', clock_offset_secs: -3600, clock_offset_floor: floor });
    assert.match(f.stages.at(-1).detail, /^This device's clock looks about 60 minutes slow\. A gap this close/);
  }
  const fast = trustWait({ trust: 'anchored', reason: 'trust_unavailable', clock: 'fast', clock_offset_secs: 3600,
    clock_offset_floor: true });
  assert.match(fast.stages.at(-1).detail, /^The newest registry data is about 60 minutes old/);
  assert.match(fast.context.$('.loading-retry-note').text(), /check the time zone/);
});

test('a clock verdict with no measured offset names the direction without a number', () => {
  for (const [clock, start] of [['slow', "This device's clock looks slow. "],
    ['fast', "The newest registry data is older than this device's clock allows. "]]) {
    const detail = trustWait({ trust_cause: 'clock', clock }).stages.at(-1).detail;
    assert.ok(detail.startsWith(start), detail);
    assert.doesNotMatch(detail, /\d|about/);
  }
});

test('the clock offset is rounded and never shown to the second', () => {
  const f = fixture(), size = seconds => f.load.clockOffsetText(seconds);
  for (const [seconds, text] of [[0, 'about a minute'], [30, 'about a minute'], [59, 'about a minute'],
    [119, 'about a minute'], [-119, 'about a minute'], [120, 'about 2 minutes'], [-120, 'about 2 minutes'],
    [149, 'about 2 minutes'], [150, 'about 3 minutes'], [5399, 'about 90 minutes'], [-5399, 'about 90 minutes'],
    [5400, 'about 1.5 hours'], [-5400, 'about 1.5 hours'], [6299, 'about 1.5 hours'], [6300, 'about 2 hours'],
    [7300, 'about 2 hours'], [19770, 'about 5.5 hours'], [-19830, 'about 5.5 hours'], [172799, 'about 48 hours'],
    [172800, 'about 2 days'], [-200000, 'about 2 days'], [216000, 'about 3 days'], [31535999, 'about 365 days'],
    [31536000, 'more than a year'], [4e7, 'more than a year']]) {
    assert.equal(size(seconds), text, String(seconds));
  }
  // A lower bound is rounded down, so it never claims more than was measured.
  for (const [seconds, text] of [[91, 'at least a minute'], [-119, 'at least a minute'], [179, 'at least 2 minutes'],
    [-2999, 'at least 49 minutes'], [5399, 'at least 89 minutes'], [5400, 'at least 1.5 hours'],
    [-7199, 'at least 1.5 hours'], [19799, 'at least 5 hours'], [172799, 'at least 47.5 hours'],
    [259199, 'at least 2 days'], [31535999, 'at least 364 days'], [31536000, 'more than a year'],
    [4e7, 'more than a year']]) {
    assert.equal(f.load.clockOffsetText(seconds, true), text, String(seconds));
  }
  for (const missing of [null, undefined, NaN, Infinity, -Infinity, '180', true, {}]) assert.equal(size(missing), '');
});

test('each registry trust cause has its own fixed explanation', () => {
  for (const [trust_cause, label, detail] of [
    ['sources', 'Waiting for the name registry', /name servers are slow to answer\. EpixNet keeps trying/],
    ['disagreement', 'Checking the Epix name registry', /gave different answers\..*will not open a name it cannot verify/],
    ['storage', 'Checking the Epix name registry', /could not update its registry checkpoint.*If the folder is writable and the disk is not full, open Connection activity/],
    ['route', 'Connecting privately', /checked as soon as the private route is ready/],
  ]) {
    const f = trustWait({ trust_cause, detail: 'https://rpc.example: raw node error' });
    assert.equal(f.stages.at(-1).label, label, trust_cause);
    assert.match(f.stages.at(-1).detail, detail, trust_cause);
    assert.doesNotMatch(f.stages.at(-1).detail, /rpc\.example|raw node error/, 'the node detail stays out of the ticker');
    assert.equal(f.context.$('.loading-retry-note').text(), LOOKUP_NOTE);
    assert.equal(f.context.$('.loading-retry-status').attr('data-state'), 'discovering');
    assert.doesNotMatch(f.renderedHTML(), /button-retry|Retry now/i, trust_cause);
  }
  const both = trustWait({ trust_cause: 'sources', clock: 'fast', clock_offset_secs: 600 });
  assert.equal(both.stages.at(-1).label, "Check this device's clock", 'the clock outranks every cause');
});

test('slow name servers show the reached count without waiting', () => {
  const sources = extra => trustWait({ trust_cause: 'sources', ...extra }).stages.at(-1).detail;
  assert.match(sources({ sources_reachable: 1, sources_total: 4 }), /more time\. Reached 1 of 4 name servers\.$/);
  assert.match(sources({ sources_total: 4 }), /Reached 0 of 4 name servers\.$/);
  assert.doesNotMatch(sources({ sources_reachable: 1 }), /Reached/);
});

test('an unnamed registry wait keeps the default text and its 45 second server count', () => {
  for (const extra of [{}, { trust_cause: 'other' }, { trust_cause: 'constructor' }, { trust_cause: 7 },
    { trust: 'anchored', reason: 'trust_unavailable' }, { clock: 'wrong', clock_offset_secs: 900 },
    { trust_cause: 'clock' }, { trust_cause: 'clock', clock_offset_secs: -180 }]) {
    const status = trustStatus({ sources_reachable: 2, sources_total: 4, ...extra });
    const f = fixture(); f.context.window.resolving_host = 'fresh.epix';
    assert.equal(f.load.trustWaitText(status), null);
    f.load.showResolveStatus(status);
    assert.deepEqual(f.stages.at(-1), { label: 'Checking the Epix name registry', detail: TRUST_DEFAULT, error: false });
    assert.equal(f.context.$('.loading-retry-note').text(), LOOKUP_NOTE);
    f.advance(44000); f.load.showResolveStatus(status);
    assert.equal(f.stages.at(-1).detail, TRUST_DEFAULT);
    f.advance(1000); f.load.showResolveStatus(status);
    assert.equal(f.stages.at(-1).detail, TRUST_DEFAULT + ' Reached 2 of 4 name servers.');
  }
});

test('the node detail is printed to the activity console once per explanation', () => {
  const f = fixture(); f.context.window.resolving_host = 'fresh.epix';
  const notes = () => f.lines.filter(line => line.startsWith('Name registry detail: ')).length;
  const printed = () => f.context.$('log-line .console-detail').text();
  const show = extra => f.load.showResolveStatus(trustStatus(extra));
  const slow = { trust_cause: 'clock', clock: 'slow', clock_offset_secs: -180 };
  show({ ...slow });
  assert.equal(notes(), 0, 'nothing to print until the node sends a detail');
  show({ ...slow, detail: 'block time 180s ahead of the local clock' });
  assert.equal(notes(), 1);
  assert.equal(printed(), 'block time 180s ahead of the local clock');
  show({ ...slow, detail: 'block time 181s ahead of the local clock', attempts: 2 });
  show({ ...slow, detail: 'block time 182s ahead of the local clock', attempts: 3 });
  assert.equal(notes(), 1, 'a retry rewords the detail without changing the explanation');
  show({ trust_cause: 'sources', detail: 'only 1 of 4 sources answered' });
  assert.equal(notes(), 2);
  assert.equal(printed(), 'only 1 of 4 sources answered');
  show({ trust_cause: 'sources', detail: '' });
  show({ trust_cause: 'sources', detail: { text: 'not a string' } });
  assert.equal(notes(), 2);
  show({ ...slow, detail: 'block time 190s ahead of the local clock' });
  assert.equal(notes(), 3, 'a returning cause is a new explanation');
  for (const state of ['idle', 'resolving', 'waiting_network', 'failed']) {
    f.load.showResolveStatus({ state, trust_cause: 'route', clock: 'fast', detail: 'not a trust wait' });
  }
  assert.equal(notes(), 3, 'other states print no node detail');
  assert.notEqual(f.context.$('.loading-details').prop('open'), true, 'the details stay closed');
});

test('a clock verdict or trust cause changes no other lookup state', () => {
  const f = fixture(); f.context.window.resolving_host = 'fresh.epix';
  const trust = { trust_cause: 'sources', clock: 'slow', clock_offset_secs: -180, sources_reachable: 1, sources_total: 4 };
  for (const [status, label, detail] of [
    [{ state: 'idle' }, 'Looking up fresh.epix', 'EpixNet is checking the name registry automatically.'],
    [{ state: 'resolving', reason: 'rpc_error' }, 'Looking up fresh.epix', "The Epix name service didn't answer. Trying again automatically."],
    [{ state: 'waiting_network' }, 'Waiting for the name registry', "The Epix name servers haven't answered yet. EpixNet will keep checking automatically."],
    [{ state: 'failed', reason: 'tor_required' }, 'Connecting to Tor', 'The name lookup will continue when Tor is available.'],
    [{ state: 'failed', reason: 'rpc_error' }, 'Waiting for the name registry', "The name lookup hasn't completed yet. EpixNet will try again automatically."],
  ]) {
    f.load.showResolveStatus({ ...status, ...trust });
    assert.deepEqual(f.stages.at(-1), { label, detail, error: false }, status.state);
    assert.equal(f.context.$('.loading-retry-note').text(), LOOKUP_NOTE, status.state);
    assert.equal(f.context.$('.loading-retry-status').attr('data-state'), 'discovering', status.state);
  }
  f.load.showResolveStatus({ state: 'failed', reason: 'offline_policy', ...trust });
  assert.equal(f.stages.at(-1).label, 'Offline mode');
  assert.equal(f.context.$('.loading-retry-status').attr('data-state'), 'paused');
  assert.equal(f.context.$('.loading-auto-label').text(), 'Connection paused');
  assert.equal(f.context.$('.loading-retry-note').text(), 'Change offline mode in Connection settings to continue.');
  // The clock text does not leave a paused chip behind, and a pause does not stick to it.
  f.load.showResolveStatus(trustStatus({ ...trust, attempts: 3 }));
  assert.equal(f.context.$('.loading-retry-status').attr('data-state'), 'discovering');
  assert.equal(f.context.$('.loading-auto-label').text(), 'Automatic lookup is on');
  assert.equal(f.context.$('.loading-attempt').text(), 'Attempt 3');
  assert.equal(f.context.$('.loading-auto-help').text(), 'You can leave this tab open while EpixNet keeps checking.');
});

test('node detail in the activity console is text, capped, and never markup', () => {
  const f = fixture(); f.context.window.resolving_host = 'fresh.epix';
  const real = f.context.window.Loading.prototype.printLine, printed = [];
  f.load.printLine = function (text, type) { const line = real.call(this, text, type); printed.push(line); return line; };
  const hostile = '<img src=x onerror=alert(1)> from https://rpc.example/status';
  f.load.showResolveStatus(trustStatus({ trust_cause: 'other', detail: hostile }));
  assert.equal(printed.at(-1).find('.console-detail').text(), hostile);
  f.load.showResolveStatus(trustStatus({ trust_cause: 'disagreement', detail: '<b>'.repeat(200) }));
  const capped = printed.at(-1).find('.console-detail').text();
  assert.equal(capped, '<b>'.repeat(100) + '\u2026');
  assert.equal(printed.length, 3, 'one label line, then one detail line per explanation');
  // Every string handed to the HTML parser is fixed wrapper text.
  assert.match(f.renderedHTML(), /Name registry detail: <span class='console-detail'><\/span>/);
  assert.doesNotMatch(f.renderedHTML(), /<img|onerror|<b>|rpc\.example/);
  f.load.screen_visible = false;
  f.load.showResolveStatus(trustStatus({ trust_cause: 'storage', detail: 'hidden screen' }));
  f.load.screen_visible = true;
  f.load.showResolveStatus(trustStatus({ trust_cause: 'storage', detail: 'visible again' }));
  assert.equal(printed.at(-1).find('.console-detail').text(), 'visible again', 'a line lost to a hidden screen is printed later');
});

test('the looked-up name in the activity console is text and never markup', () => {
  const f = fixture(); const hostile = '<img src=x onerror=alert(1)>.epix';
  f.context.window.resolving_host = hostile;
  const real = f.context.window.Loading.prototype.printLine, printed = [];
  f.load.printLine = function (text, type) { const line = real.call(this, text, type); printed.push(line); return line; };
  f.load.showResolveStatus({ state: 'idle' });
  assert.equal(printed.at(-1).find('.console-label').text(), 'Looking up ' + hostile);
  f.load.showResolveStatus({ state: 'failed', reason: 'mistyped_address' });
  assert.equal(printed.at(-1).find('.console-label').text(), 'Mistyped address', 'an error label is text too');
  assert.equal(printed.length, 2, 'one line per label');
  assert.doesNotMatch(f.renderedHTML(), /<img|onerror/);
});

test('receiving index.html before the other core files does not dismiss the loader', () => {
  const f = fixture(); f.wrapper.setXiteInfo(info(['file_done', 'index.html']));
  assert.equal(f.load.screen_visible, true);
  assert.equal(f.load.stage_index, 2, 'still downloading the remaining core files');
});

test('a retryable error document never counts as the loaded xite', () => {
  // The placeholder announces itself from inside the opaque frame; the
  // wrapper cannot read the frame's document.
  const f = fixture(); f.wrapper.xite_info = info(null);
  f.wrapper.setInnerLoadState('waiting');
  f.wrapper.onPageLoad();
  assert.equal(f.load.screen_visible, true);
  assert.equal(f.wrapper.inner_loaded, false);
});

test('a frame still on about:blank is not the loaded xite', () => {
  const f = fixture(); f.wrapper.xite_info = info(null);
  f.innerDocument.location.href = 'about:blank';
  f.wrapper.onPageLoad();
  assert.equal(f.wrapper.inner_loaded, false);
  assert.equal(f.load.screen_visible, true);
});

test('automatic retry countdown follows the backend deadline without scheduling a retry itself', () => {
  const f = fixture(); let commands = 0; f.wrapper.ws.cmd = () => commands++;
  f.load.showCloneStatus({ state: 'waiting', attempt: 2, reason: 'no_peers', next_retry_at: 1006 });
  assert.match(f.context.$('.loading-retry-note').text(), /6s/);
  f.advance(5000);
  assert.match(f.context.$('.loading-retry-note').text(), /1s/);
  f.advance(5000);
  assert.match(f.context.$('.loading-retry-note').text(), /waiting/i);
  assert.equal(commands, 0, 'only the node schedules automatic retries');
  assert.equal(f.stages.at(-1).error, false);
});

test('a waiting state with no deadline never invents a countdown', () => {
  const f = fixture();
  f.load.showCloneStatus({ state: 'waiting', attempt: 1, reason: 'files_unavailable', next_retry_at: null });
  assert.match(f.context.$('.loading-retry-note').text(), /automatically/);
  assert.doesNotMatch(f.context.$('.loading-retry-note').text(), /\d+s/);
  assert.equal(f.load.retry_timer, null);
});

test('the next discovery attempt restores searching while retaining downloaded progress', () => {
  const f = fixture(); f.load.setTransfer(3, 10, 1);
  f.load.showCloneStatus({ state: 'downloading', attempt: 1 });
  f.load.showCloneStatus({ state: 'waiting', attempt: 1, next_retry_at: 1030 });
  f.load.showCloneStatus({ state: 'discovering', attempt: 2, peers: 0 });
  assert.equal(f.load.stage_index, 0);
  assert.equal(f.load.files_done, 3);
  assert.equal(f.context.$('.transfer-count').text(), '3 of 10 files');
  assert.equal(f.load.retry_timer, null);
  f.load.showCloneStatus({ state: 'waiting', attempt: 1, next_retry_at: 1030 });
  assert.equal(f.load.clone_status.attempt, 2, 'late events cannot resurrect an earlier retry');
});

test('automatic attempts retain the wrapper and saved files without issuing retry commands', () => {
  const f = fixture(), requests = [];
  f.wrapper.ws.cmd = (cmd) => requests.push(cmd);
  f.load.setTransfer(3, 6, 1);
  f.load.showCloneStatus({ state: 'waiting', attempt: 2, reason: 'files_unavailable', next_retry_at: 1003 });
  f.advance(3000);
  f.load.showCloneStatus({ state: 'discovering', attempt: 3, peers: 0 });
  assert.equal(f.context.$('.loading-attempt').text(), 'Attempt 3');
  assert.match(f.context.$('.loading-retry-note').text(), /automatically/i);
  assert.equal(f.context.$('.transfer-count').text(), '3 of 6 files');
  assert.equal(f.reloaded(), 0);
  assert.deepEqual(requests, []);
  assert.equal(f.load.screen_visible, true);
});

test('name lookup keeps observing backend recovery without a manual retry command', () => {
  const f = fixture(), requests = [];
  f.context.window.resolving_host = 'rare.epix';
  f.wrapper.ws.cmd = (cmd, params, callback) => {
    requests.push(cmd);
    callback({ state: 'waiting_network' });
  };
  f.wrapper.startResolvePoll();
  f.advance(5000);
  assert.equal(requests.length, 6);
  assert.ok(requests.every(cmd => cmd === 'resolveStatus'));
  assert.equal(f.reloaded(), 0);
});

test('a verified clone with a ready document can open before slow resources finish', () => {
  for (const readyFirst of [false, true]) {
    const f = fixture();
    f.wrapper.setXiteInfo(info(null, { clone_status: { state: 'downloading', attempt: 1 } }));
    const ready = () => f.wrapper.innerIsReady(true);
    const complete = () => f.wrapper.setXiteInfo(info(null, { clone_status: { state: 'complete', attempt: 1 } }));
    if (readyFirst) ready(); else complete();
    assert.equal(f.load.screen_visible, true);
    if (readyFirst) complete(); else ready();
    assert.equal(f.load.screen_visible, false);
    assert.equal(f.wrapper.inner_loaded, true);
    assert.equal(f.reloaded(), 0);
  }
});

test('readiness cannot dismiss the loader for a blank frame or an oversize clone', () => {
  for (const blank of [true, false]) {
    const f = fixture();
    if (blank) f.innerDocument.location.href = 'about:blank';
    f.load.showTooLarge = () => {};
    f.wrapper.setXiteInfo(info(null, { clone_status: { state: 'complete', attempt: 1 },
      settings: { permissions: [], size: blank ? 100 : 12 * 1024 * 1024 } }));
    f.wrapper.innerIsReady(true);
    assert.equal(f.load.screen_visible, true);
  }
});

test('a page at its exact size limit can open', () => {
  const f = fixture();
  f.wrapper.setXiteInfo(info(null, { settings: { permissions: [], size: 10 * 1024 * 1024 } }));
  f.wrapper.onPageLoad();
  assert.equal(f.load.screen_visible, false);
});

test('completion clears the progress strip even with stale or reset worker counts', () => {
  for (const snapshot of [false, true]) {
    const f = fixture();
    f.context.window.address = 'test.epix';
    const publish = params => f.wrapper.handleMessageWebsocket({ cmd: 'setSiteInfo', params });
    const batch = info(null, { clone_status: { state: 'downloading', attempt: 2 } });
    const complete = info(null, { clone_status: { state: 'complete', attempt: 2 } });
    const bar = f.context.$('.progressbar').values;
    publish(batch);
    publish({ ...complete, address: 'other.epix' });
    publish(info(null, { started_task_num: 0 }));
    f.advance(500);
    assert.equal(bar.opacity, '1');
    if (snapshot) {
      f.wrapper.ws.cmd = (_, params, callback) => callback({ ...complete, started_task_num: 0, tasks: 0, bad_files: 0 });
      f.context.Wrapper.prototype.reloadXiteInfo.call(f.wrapper);
    } else {
      publish(complete);
    }
    publish(batch); // A late worker callback cannot restart a completed attempt.
    f.advance(500);
    assert.equal(bar.opacity, '0');
    f.wrapper.innerIsReady(true);
    assert.equal(f.load.screen_visible, false, 'the late callback did not cancel verified completion');
    publish({ ...complete, workers: 1, bad_files: undefined });
    assert.equal(bar.opacity, '1', 'subsequent active downloads still have progress');
    assert.equal(bar.transform, 'scaleX(0.5)');
    publish({ ...complete, workers: 0, tasks: 0 });
    f.advance(500);
    assert.equal(bar.opacity, '0');
    publish(info(null, { clone_status: { state: 'downloading', attempt: 3 } }));
    assert.equal(bar.opacity, '1');
  }
});

test('a completed clone retries a waiting iframe once and dismisses only its real document', () => {
  const f = fixture(); let reloads = 0;
  f.wrapper.setInnerLoadState('waiting');
  f.wrapper.reloadIframe = () => { reloads++; f.wrapper.inner_load_state = null; };
  const complete = info(['clone_status', 'complete'], { tasks: 0, bad_files: 0, clone_status: { state: 'complete', attempt: 2 } });
  f.wrapper.setXiteInfo(complete); f.wrapper.setXiteInfo(complete);
  assert.equal(reloads, 1);
  assert.equal(f.load.screen_visible, true);
  f.wrapper.onPageLoad();
  assert.equal(f.load.screen_visible, false);
  assert.equal(f.wrapper.inner_loaded, true);
});

test('a placeholder announcing itself after the clone completed is reloaded once', () => {
  // The announcement can reach the wrapper after the clone finished (a
  // slow frame): the recovery must still happen, and only once.
  const f = fixture(); let reloads = 0;
  f.wrapper.reloadIframe = () => { reloads++; f.wrapper.inner_load_state = null; };
  f.wrapper.xite_info = info(['clone_status', 'complete'], { clone_status: { state: 'complete', attempt: 1 } });
  f.wrapper.setInnerLoadState('waiting');
  f.wrapper.setInnerLoadState('waiting');
  assert.equal(reloads, 1);
  assert.equal(f.wrapper.inner_loaded, false);
});

test('the first retry event reaches the loader before siteInfo establishes its address', () => {
  const f = fixture(); f.context.window.address = 'test.epix'; f.wrapper.address = null;
  f.wrapper.handleMessageWebsocket({ cmd: 'setSiteInfo', params: info(['clone_status', 'waiting'], {
    clone_status: { state: 'waiting', attempt: 1, reason: 'no_peers', next_retry_at: 1030 },
  }) });
  assert.equal(f.load.clone_status && f.load.clone_status.state, 'waiting');
  f.wrapper.handleMessageWebsocket({ cmd: 'setSiteInfo', params: info(['clone_status', 'complete'], {
    address: 'unrelated.epix', clone_status: { state: 'complete', attempt: 2 },
  }) });
  assert.equal(f.load.clone_status.state, 'waiting', 'other xites never change this loader');
});

test('a waiting iframe fetches the current clone status as soon as the websocket opens', () => {
  const f = fixture(); let refreshes = 0;
  f.wrapper.inner_loaded = false;
  f.wrapper.reloadXiteInfo = () => refreshes++;
  f.wrapper.onOpenWebsocket();
  assert.equal(refreshes, 1, 'waiting documents need an immediate snapshot too');
});

test('waiting and paused states never report a stale peer as actively sending files', () => {
  for (const state of ['waiting', 'paused', 'discovering']) {
    const f = fixture(); f.load.setTransfer(3, 6, 1);
    f.load.showCloneStatus({ state, attempt: 2, reason: 'files_unavailable', next_retry_at: 1030 });
    assert.equal(f.context.$('.transfer-count').text(), '3 of 6 files');
    assert.doesNotMatch(f.context.$('.transfer-peers').text(), /sending/i, state);
    f.load.showCloneStatus({ state: 'downloading', attempt: 2 });
    f.load.setTransfer(4, 6, 2);
    assert.equal(f.context.$('.transfer-peers').text(), '2 peers sending files');
  }
});

test('a reconnect snapshot restores saved download progress without waiting for another file event', () => {
  const f = fixture();
  f.wrapper.setXiteInfo(info(null, {
    started_task_num: 6, tasks: 3, bad_files: 3, peers_serving: 1,
    clone_status: { state: 'waiting', attempt: 3, reason: 'files_unavailable', next_retry_at: 1030 },
  }));
  assert.equal(f.context.$('.transfer-count').text(), '3 of 6 files');
  assert.equal(f.context.$('.transfer-peers').text(), 'Downloaded files are kept');
});

test('a nonce-secured xite still hears its placeholder announce itself', () => {
  // postmessage_nonce_security makes onMessageInner drop unsigned inner
  // messages; the placeholder signs its announce with the nonce from its URL.
  const f = fixture(); let reloads = 0;
  f.context.window.postmessage_nonce_security = true;
  f.context.window.wrapper_nonce = 'abc123';
  f.wrapper.opener_tested = true;
  f.wrapper.reloadIframe = () => { reloads++; f.wrapper.inner_load_state = null; };
  f.wrapper.xite_info = info(['clone_status', 'complete'], { clone_status: { state: 'complete', attempt: 1 } });
  f.wrapper.onMessageInner({ origin: 'null', data: { cmd: 'innerLoadState', params: 'waiting' }, source: f.wrapper.inner });
  assert.equal(f.wrapper.inner_load_state, undefined, 'an unsigned announce is dropped');
  f.wrapper.onMessageInner({ origin: 'null', data: { cmd: 'innerLoadState', params: 'waiting', wrapper_nonce: 'abc123' }, source: f.wrapper.inner });
  assert.equal(reloads, 1, 'the signed announce reaches the recovery');
  assert.equal(f.wrapper.inner_loaded, false);
});

test('only the inner frame may command the wrapper', () => {
  const f = fixture(); let reloads = 0;
  f.wrapper.opener_tested = true;
  f.wrapper.reloadIframe = () => { reloads++; };
  f.wrapper.xite_info = info(['clone_status', 'complete'], { clone_status: { state: 'complete', attempt: 1 } });
  const stranger = {};
  f.wrapper.onMessageInner({ origin: 'null', data: { cmd: 'innerLoadState', params: 'waiting' }, source: stranger });
  assert.equal(f.wrapper.inner_load_state, undefined, 'a message from another window is ignored');
  assert.equal(reloads, 0);
  f.wrapper.onMessageInner({ origin: 'null', data: { cmd: 'innerLoadState', params: 'waiting' }, source: f.wrapper.inner });
  assert.equal(f.wrapper.inner_load_state, 'waiting');
});
