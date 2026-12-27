'use strict';

// Run with node --test tests/luci-performance.cjs. No browser or OpenWrt needed.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = name => fs.readFileSync(path.join(__dirname,
    '../openwrt/luci-app-shum/htdocs/luci-static/resources/view/shum', name + '.js'), 'utf8');

test('LuCI transfer rates, graph limits, pause and counter reset', async () => {
    for (const name of ['i18n', 'settings']) new Function(source(name));
    let tick, time = 0, requests = 0, points = 0, removed = false;
    const doc = { hidden: false };
    const stats = { ws_bulk_sessions: 1, ws_bulk_download_bytes: 1048576, ws_bulk_upload_bytes: 1024,
        bytes_out: 0, bytes_in: 0, h2_requests: 1,
        performance: { mode: 'auto', reason: 'cpu', pipeline: 2, ceiling: 4,
            changes: Array(12).fill({ timestamp: 0, pipeline: 2, reason: 'cpu' }) } };
    const status = { tg_proxy_running: true, tg_stats: stats };
    const rpc = { declare: () => async () => { requests++; return status; } };
    const poll = {
        add(fn, period) { tick = fn; assert.equal(period, 5); },
        start() {}, remove(fn) { removed = fn === tick; }
    };
    const context = {
        clearRect() { points = 0; }, beginPath() {}, stroke() {},
        moveTo() { points++; }, lineTo() { points++; }
    };
    const nodes = [];
    function E(tag, attrs, content) {
        const node = { tag, ...attrs, style: {}, content, getContext: () => context,
            replaceChildren(...children) { this.content = children; } };
        nodes.push(node);
        return node;
    }
    class Clock extends Date { static now() { return time; } }
    const page = new Function('view', 'rpc', 'poll', 'i18n', 'E', 'document', 'Date', source('status'))(
        { extend: v => v }, rpc, poll, { tr: s => s }, E, doc, Clock);
    const root = page.render({ status });
    const speed = nodes.find(n => n.tag === 'div' && n.content?.[0]?.content?.startsWith?.('↓'));
    assert.ok(nodes.some(n => typeof n.content === 'string' &&
        n.content.includes('WebSocket') && n.content.includes('1.00 MiB') && n.content.includes('1.0 KiB')));
    assert.equal(nodes.find(n => n.tag === 'ol').content.length, 10);
    for (let i = 0; i < 65; i++) {
        time += 5000;
        stats.bytes_out += 10000000;
        stats.bytes_in += 2500000;
        await tick();
    }
    assert.equal(points, 120);
    assert.match(speed.content[0].content, /2\.00 MB\/s/);
    assert.match(speed.content[1].content, /0\.50 MB\/s/);
    doc.hidden = true;
    await tick();
    assert.equal(requests, 65);
    doc.hidden = false;
    time += 20000;
    await tick();
    assert.equal(points, 0);
    stats.bytes_in = 0;
    time += 5000;
    await tick();
    assert.match(speed.content[1].content, /—/);
    root.isConnected = false;
    await tick();
    assert.ok(removed);
});
