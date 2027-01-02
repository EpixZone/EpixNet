// Exercise production action methods with controlled command completion.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '../../crates/epix-plugins/media/sidebar/all.js'), 'utf8');
const methods = ['t', 'escapeText', 'notify', 'notifyError', 'setActionBusy', 'runAction', 'publish', 'sign', 'withSigningKey', 'setXiteInfo'].map(name => {
  const start = source.indexOf(`Sidebar.prototype.${name} = function(`);
  const end = source.indexOf('\n    };', start);
  assert.ok(start >= 0 && end > start, `production ${name} method exists`);
  return source.slice(start, end + 7);
}).join('\n');

function fixture() {
  const context = vm.createContext({RateLimit() {}});
  vm.runInContext('var Sidebar = function() {};\n' + methods, context);
  const sidebar = Object.create(context.Sidebar.prototype);
  const requests = [], prompts = [], progress = [], notices = [];
  sidebar.wrapper = {
    xite_info: {auth_address: 'selected-author', privatekey: false},
    ws: {cmd(command, params, done) {requests.push({command, params, done});}},
    displayPrompt(message, type, label, placeholder, done) {prompts.push({message, type, done});},
    displayProgress(...args) {progress.push(args);},
    notifications: {add(...args) {notices.push(args);}},
  };
  return {sidebar, requests, prompts, progress, notices};
}

test('repeated signing clicks share one outstanding rules lookup', () => {
  const f = fixture(), keys = [];
  f.sidebar.withSigningKey('content.json', key => keys.push(key));
  f.sidebar.withSigningKey('content.json', key => keys.push(key));
  assert.equal(f.requests.length, 1);
  assert.equal(f.requests[0].command, 'fileRules');
  assert.equal(f.requests[0].params.inner_path, 'content.json');
  f.requests[0].done({signers: ['selected-author']});
  assert.deepEqual(keys, [null]);
  assert.equal(f.sidebar.signing_key_pending, false);
});

test('dismissing the password prompt without its callback permits another signing attempt', () => {
  const f = fixture(), keys = [];
  f.sidebar.withSigningKey('content.json', key => keys.push(key));
  f.requests[0].done({signers: ['owner']});
  assert.equal(f.prompts.length, 1);
  assert.equal(f.prompts[0].type, 'password');
  // Wrapper.displayPrompt dismissal deliberately does not call done.
  f.sidebar.withSigningKey('content.json', key => keys.push(key));
  assert.equal(f.requests.length, 2, 'a dismissed prompt cannot strand the lookup guard');
  f.requests[1].done({signers: ['owner']});
  assert.equal(f.prompts.length, 2);
  f.prompts[1].done('supplied-private-key');
  assert.deepEqual(keys, ['supplied-private-key']);
});

test('failed rules lookup releases the guard and reports the error', () => {
  const f = fixture();
  f.sidebar.withSigningKey('content.json', () => assert.fail('invalid rules cannot sign'));
  f.requests[0].done({error: '<unavailable>'});
  assert.equal(f.sidebar.signing_key_pending, false);
  assert.equal(f.notices[0][1], 'error');
  assert.ok(f.notices[0][2].includes('&lt;unavailable&gt;'));
  f.sidebar.withSigningKey('content.json', () => {});
  assert.equal(f.requests.length, 2);
});

test('signing suppresses duplicate commands and lookups until completion, then allows retry', () => {
  const f = fixture();
  f.sidebar.sign('content.json', 'stored');
  f.sidebar.sign('content.json', 'stored');
  f.sidebar.withSigningKey('content.json', () => assert.fail('already signing'));
  assert.equal(f.requests.length, 1);
  assert.equal(f.requests[0].command, 'siteSign');
  assert.equal(f.requests[0].params.privatekey, 'stored');
  assert.equal(f.sidebar.pending_actions['#button-sign-publish'], true);
  f.requests[0].done({error: 'Signing rejected'});
  assert.equal(f.sidebar.pending_actions['#button-sign-publish'], undefined);
  assert.equal(f.progress.at(-1)[2], -1);
  assert.equal(f.notices.at(-1)[1], 'error');
  f.sidebar.sign('content.json', 'stored');
  assert.equal(f.requests.length, 2);
  f.requests[1].done('ok');
  assert.equal(f.progress.at(-1)[2], 100);
  assert.equal(f.sidebar.pending_actions['#button-sign-publish'], undefined);
});

test('repeated prompt submissions cannot send duplicate siteSign requests', () => {
  const f = fixture();
  f.sidebar.withSigningKey('content.json', key => f.sidebar.sign('content.json', key));
  f.requests[0].done({signers: ['owner']});
  f.prompts[0].done('supplied-private-key');
  f.prompts[0].done('supplied-private-key');
  assert.deepEqual(f.requests.map(request => request.command), ['fileRules', 'siteSign']);
  assert.equal(f.requests[1].params.inner_path, 'content.json');
  f.requests[1].done('ok');
  assert.equal(f.progress.at(-1)[2], 100);
});

test('sidebar publishing requests delivery status without inbox cleanup authority', () => {
  const {sidebar, requests, notices} = fixture();
  for (const response of [
    {published: false, queued: true, peers: 0},
    {published: true, peers: 2},
    {published: false, peers: 0},
    'ok',
  ]) {
    const sign = response.published !== false;
    sidebar.publish('data/users/content.json', 'stored', sign);
    sidebar.publish('data/users/content.json', 'stored', sign);
    assert.equal(requests.length, 1);
    const request = requests.pop();
    assert.equal(request.command, 'sitePublish');
    assert.deepEqual({...request.params}, {
      inner_path: 'data/users/content.json', sign, privatekey: 'stored',
      update_changed_files: true, publish_status: true,
    });
    request.done(response);
    assert.equal(sidebar.pending_actions['#button-sign-publish'], undefined);
    assert.equal(notices.length, 0, 'the node already sent the delivery notice');
  }
  sidebar.publish('content.json', 'stored');
  requests.pop().done({error: '<invalid signature>'});
  assert.equal(notices[0][1], 'error');
  assert.match(notices[0][2], /Publishing failed.*&lt;invalid signature&gt;/);
});

function publishingPanel(sidebar, outcomes) {
  const context = vm.createContext({});
  const start = source.indexOf('class PublishingPanel {');
  const end = source.indexOf('class XiteSigners extends', start);
  const panel = vm.runInContext(source.slice(start, end) + '\nObject.create(PublishingPanel.prototype)', context);
  const calls = [];
  Object.assign(panel, {
    sidebar, retry: {}, statusText: {classList: {toggle() {}}},
    t: message => message, checkContext() {},
    async request(command, params) {
      assert.equal(command, 'sitePublish');
      calls.push({...params});
      return outcomes.shift();
    },
  });
  return {panel, calls};
}

test('a queued signer update has no failure or manual retry, and clears only for this root', async () => {
  const {sidebar} = fixture();
  const {panel, calls} = publishingPanel(sidebar, [{published: false, queued: true}]);
  sidebar.wrapper.xite_info.address = 'owner';
  sidebar.signers = panel;
  await panel.publish('1');
  assert.deepEqual(calls, [{inner_path: 'content.json', sign: false, publish_status: true}]);
  assert.match(panel.statusText.textContent, /automatic retry/);
  assert.equal(panel.retry.hidden, true);
  sidebar.setXiteInfo({address: 'another', publish_pending: false});
  sidebar.setXiteInfo({address: 'owner', publish_pending: true});
  assert.match(panel.statusText.textContent, /automatic retry/);
  sidebar.setXiteInfo({address: 'owner', publish_pending: false});
  assert.equal(panel.statusText.textContent, '');
});

test('a grant offers both signed manifests in order, including offline', async () => {
  const {sidebar} = fixture();
  const queued = {published: false, queued: true};
  const {panel, calls} = publishingPanel(sidebar, [queued, queued]);
  sidebar.wrapper.xite_info.address = 'owner';
  sidebar.directories = panel;
  await panel.publish('2', 'content.json', 'gallery/content.json');
  assert.deepEqual(calls, [
    {inner_path: 'content.json', sign: false, publish_status: true},
    {inner_path: 'gallery/content.json', sign: false, publish_status: true},
  ]);
  sidebar.setXiteInfo({address: 'owner', publish_pending: false});
  assert.match(panel.statusText.textContent, /automatic retry/);
  assert.equal(panel.retry.hidden, true);
});

test('a failed queue save keeps the signed manifest available for a manual retry', async () => {
  const {sidebar} = fixture();
  const {panel, calls} = publishingPanel(sidebar, [{published: false}, {published: true}, 'ok']);
  const child = 'gallery/content.json';
  await assert.rejects(panel.publish('3', child), /Retry publishing/);
  assert.equal(panel.retry.hidden, false);
  assert.equal(panel.retry.textContent, 'Retry publishing');
  await panel.publish(panel.lastSigned, panel.lastPath);
  assert.equal(panel.retry.textContent, 'Publish again');
  assert.equal(panel.statusText.textContent, 'Changes published.');
  await panel.publish(panel.lastSigned, panel.lastPath);
  assert.match(panel.statusText.textContent, /Check the publish notification/);
  assert.equal(calls.length, 3);
  for (const params of calls) {
    assert.deepEqual(params, {inner_path: child, sign: false, publish_status: true});
  }
});
