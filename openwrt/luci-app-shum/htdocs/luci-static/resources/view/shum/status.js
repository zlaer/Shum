'require view';
'require rpc';
'require poll';
'require view.shum.i18n as i18n';

const callStatus = rpc.declare({ object: 'luci.shum', method: 'status' });

return view.extend({
	load: function() {
		return callStatus().catch(function(error) {
			return { error: String(error), running: false, tg_stats: {} };
		});
	},

	render: function(data) {
		const tr = (i18n && typeof i18n.tr === 'function') ? i18n.tr.bind(i18n) : function(s) { return _(s); };
		const root = E('div', { 'class': 'cbi-map shum-status-wrap' });

		function fmtBytes(n) {
			const v = Number(n) || 0;
			if (v >= 1048576) return (v / 1048576).toFixed(2) + ' MiB';
			if (v >= 1024) return (v / 1024).toFixed(1) + ' KiB';
			return v + ' B';
		}

		function makePill(kind, text) {
			const cls = kind === 'ok' ? 'shum-pill-ok' : (kind === 'off' ? 'shum-pill-off' : 'shum-pill-muted');
			return E('span', { 'class': 'shum-pill ' + cls }, text);
		}

		function makeLine(label, value) {
			return E('div', { 'class': 'shum-card-line' }, [
				E('span', { 'class': 'shum-card-label' }, label),
				E('strong', {}, String(value))
			]);
		}

		const styles = E('style', {}, [
			'.shum-status-wrap { padding-bottom: 1.5rem; margin-bottom: 0.75rem; }',
			'.shum-status-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 0.9rem; margin: 0.75rem 0 1.35rem; }',
			'.shum-card { border: 1px solid rgba(127,127,127,0.24); border-radius: 8px; padding: 0.95rem 1.05rem; background: rgba(127,127,127,0.05); display: flex; flex-direction: column; justify-content: space-between; gap: 0.55rem; }',
			'.shum-card-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; }',
			'.shum-card-title { font-size: 1rem; font-weight: 600; margin: 0; }',
			'.shum-pill { font-size: 0.78rem; font-weight: 600; padding: 0.18rem 0.55rem; border-radius: 999px; white-space: nowrap; }',
			'.shum-pill-ok { background: rgba(34,197,94,0.16); color: #16a34a; border: 1px solid rgba(34,197,94,0.35); }',
			'.shum-pill-off { background: rgba(239,68,68,0.14); color: #dc2626; border: 1px solid rgba(239,68,68,0.32); }',
			'.shum-pill-muted { background: rgba(127,127,127,0.14); color: inherit; opacity: 0.8; border: 1px solid rgba(127,127,127,0.28); }',
			'.shum-card-meta { font-size: 0.88rem; line-height: 1.45; opacity: 0.92; }',
			'.shum-card-line { display: flex; justify-content: space-between; gap: 0.5rem; padding: 0.16rem 0; }',
			'.shum-card-label { opacity: 0.72; }'
		].join('\n'));

		const update = function(val) {
			const value = val || {};
			const stats = value.tg_stats || {};

			const cardService = E('section', { 'class': 'shum-card' }, [
				E('div', {}, [
					E('div', { 'class': 'shum-card-head' }, [
						E('h4', { 'class': 'shum-card-title' }, tr('Service & Runtime')),
						makePill(value.running ? 'ok' : 'off', value.running ? tr('Running') : tr('Stopped'))
					]),
					E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
						makeLine(tr('Version'), value.version || tr('unknown')),
						makeLine('fw4', value.fw4_active ? tr('Active') : tr('Inactive')),
						makeLine('nfqws2', value.nfqws2_running ? (tr('Running') + ' (PID ' + (value.nfqws2_pid || '?') + ')') : tr('Stopped')),
						makeLine('tg_proxy', value.tg_proxy_running ? tr('Running') : tr('Stopped'))
					])
				])
			]);

			const gfText = value.game_filter && value.game_filter !== 'disabled' ? String(value.game_filter) : tr('disabled');
			const ipText = value.ipset_mode && value.ipset_mode !== 'none' ? String(value.ipset_mode) : tr('none');
			const cardDpi = E('section', { 'class': 'shum-card' }, [
				E('div', {}, [
					E('div', { 'class': 'shum-card-head' }, [
						E('h4', { 'class': 'shum-card-title' }, tr('DPI Configuration')),
						makePill(value.nfqws2_running ? 'ok' : 'muted', value.nfqws2_running ? tr('Active') : tr('Idle'))
					]),
					E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
						makeLine(tr('Preset'), value.preset || tr('unknown')),
						makeLine(tr('IP set mode'), ipText),
						makeLine(tr('Game filter'), gfText)
					])
				])
			]);

			const cardTg = E('section', { 'class': 'shum-card' }, [
				E('div', {}, [
					E('div', { 'class': 'shum-card-head' }, [
						E('h4', { 'class': 'shum-card-title' }, tr('Telegram Proxy')),
						makePill(value.tg_proxy_running ? 'ok' : 'off', value.tg_proxy_running ? tr('Running') : tr('Stopped'))
					]),
					E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
						makeLine(tr('Active / Total'), (stats.active_connections || 0) + ' / ' + (stats.intercepted || 0)),
						makeLine(tr('Passthrough / Errors'), (stats.passthrough || 0) + ' / ' + (stats.errors || 0)),
						makeLine(tr('Traffic (in / out)'), fmtBytes(stats.bytes_in) + ' / ' + fmtBytes(stats.bytes_out))
					])
				])
			]);

			const cardTransports = E('section', { 'class': 'shum-card' }, [
				E('div', {}, [
					E('div', { 'class': 'shum-card-head' }, [
						E('h4', { 'class': 'shum-card-title' }, tr('Telegram Transports')),
						makePill('muted', 'pool ' + (stats.pool_hits || 0))
					]),
					E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
						makeLine('ws / front', (stats.ws_connections || 0) + ' / ' + (stats.front || 0)),
						makeLine('cf_ws / cf_h2', (stats.cf_ws || 0) + ' / ' + (stats.cf_h2 || 0)),
						makeLine('tcp fallback', String(stats.tcp_fallback || 0))
					])
				])
			]);

			const children = [
				styles,
				E('h2', {}, tr('Shum status'))
			];

			if (value.error)
				children.push(E('p', { 'class': 'alert-message' }, String(value.error)));

			children.push(E('div', { 'class': 'shum-status-cards' }, [
				cardService,
				cardDpi,
				cardTg,
				cardTransports
			]));

			const perDc = stats.per_dc || {};
			const dcKeys = Object.keys(perDc).sort(function(a, b) { return Number(a) - Number(b); });
			if (dcKeys.length > 0) {
				const dcRows = [
					E('tr', {}, [
						E('th', {}, 'DC'),
						E('th', {}, tr('Connections')),
						E('th', {}, tr('In')),
						E('th', {}, tr('Out')),
						E('th', {}, tr('Errors'))
					])
				];
				dcKeys.forEach(function(dc) {
					const d = perDc[dc] || {};
					dcRows.push(E('tr', {}, [
						E('td', {}, 'DC ' + String(dc)),
						E('td', {}, String(d.connections || 0)),
						E('td', {}, fmtBytes(d.bytes_in)),
						E('td', {}, fmtBytes(d.bytes_out)),
						E('td', {}, String(d.errors || 0))
					]));
				});
				children.push(E('section', { 'class': 'shum-card', style: 'margin-bottom: 1.25rem;' }, [
					E('div', { 'class': 'shum-card-head' }, [
						E('h4', { 'class': 'shum-card-title' }, tr('Telegram per-DC stats')),
						makePill('muted', dcKeys.length + ' DC')
					]),
					E('table', { 'class': 'table', style: 'margin: 0.25rem 0 0;' }, [ E('tbody', {}, dcRows) ])
				]));
			}

			root.replaceChildren.apply(root, children);
		};

		update(data || {});
		poll.add(function() {
			return callStatus().then(update).catch(function(error) { update({ error: String(error), tg_stats: {} }); });
		}, 5);
		poll.start();
		return root;
	}
});
