// panel.js's server-list refresh: when /api/status names another catalogue
// than the page was rendered from, the page fetches the new list; the
// countries open afterwards are the viewer's. The revisions come from the
// real server (internal/panel/payloads_test.go):
//   node --test panel/js-tests/catalogue.test.js
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { serverPayloads } = require('./server');
const { catalogueChanged, openAfterRefresh } = require('../static/panel.js');

const steps = Object.fromEntries(serverPayloads().catalogue_steps.map((s) => [s.step, s]));

test('a page opened before the first download picks up the list when it arrives', () => {
  const opened = steps['before-download'];
  assert.equal(opened.page, '');
  assert.equal(opened.status.catalogue, '');
  assert.equal(catalogueChanged(opened.page, opened.status), false, 'nothing to fetch yet');
  assert.equal(catalogueChanged(opened.page, steps.arrived.status), true, 'the list arrived');
});

test('an unchanged list is not fetched again; a new download is', () => {
  const page = steps.arrived.page;
  assert.notEqual(page, '');
  assert.equal(page, steps.arrived.status.catalogue, 'the page and the status name the same list');
  assert.equal(catalogueChanged(page, steps.arrived.status), false);
  assert.equal(catalogueChanged(page, steps.unchanged.status), false);
  assert.equal(catalogueChanged(page, steps.changed.status), true);
  assert.equal(catalogueChanged(steps.changed.page, steps.changed.status), false);
});

test('an answer without a revision, as from an older panel, changes nothing', () => {
  const { catalogue, ...older } = steps.changed.status;
  assert.ok(typeof catalogue === 'string');
  assert.equal(catalogueChanged(steps.arrived.page, older), false);
  assert.equal(catalogueChanged('', { catalogue: null }), false);
  assert.equal(catalogueChanged('', null), false);
});

test('the countries the viewer had open stay open, by name', () => {
  const fresh = [{ name: 'Germany', open: false }, { name: 'Sweden', open: true }, { name: 'Norway', open: false }];
  assert.deepEqual([...openAfterRefresh(fresh, new Set(['Germany', 'Gone']), true)], ['Germany']);
  // The viewer closed the current server's country: it stays closed.
  assert.deepEqual([...openAfterRefresh(fresh, new Set(), true)], []);
  // A page that listed nothing takes the server's choice.
  assert.deepEqual([...openAfterRefresh(fresh, new Set(), false)], ['Sweden']);
});

const { readServers } = require('../static/panel.js');

test('server places are read only for server names with every member as text', () => {
  const HOST = /^(?:[a-z]{2}[0-9]+\.nordvpn\.com)$/;
  const place = { label: 'us9001', details: 'load 12%', city: 'Dallas', country: 'United States', flag: '🇺🇸' };
  assert.deepEqual(readServers({ 'us9001.nordvpn.com': place }, HOST), [['us9001.nordvpn.com', place]]);
  // Extra members are dropped; a missing or non-text one drops the entry.
  assert.deepEqual(readServers({ 'us9001.nordvpn.com': { ...place, html: '<b>' } }, HOST), [['us9001.nordvpn.com', place]]);
  assert.deepEqual(readServers({ 'us9001.nordvpn.com': { ...place, city: 7 } }, HOST), []);
  assert.deepEqual(readServers({ 'us9001.nordvpn.com': { label: 'us9001' } }, HOST), []);
  // A name that is not a server name, and answers that are not objects.
  assert.deepEqual(readServers({ '<img src=x>': place, '__proto__x': place }, HOST), []);
  for (const junk of [null, undefined, 'x', 7, [place]]) assert.deepEqual(readServers(junk, HOST), []);
});

const { forgetServers } = require('../static/panel.js');

test('a replaced list forgets the old one\'s places, times and look-ups', () => {
  const relayInfo = new Map([['de-ber-wg-002', { city: 'Berlin' }]]);
  const latency = new Map([['de-ber-wg-002', 12]]);
  const lookedUp = new Set(['de-ber-wg-002']);
  forgetServers(relayInfo, latency, lookedUp);
  assert.equal(relayInfo.size + latency.size + lookedUp.size, 0);
});
