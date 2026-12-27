'require view';
'require rpc';
'require poll';
'require view.shum.i18n as i18n';

const callStatus = rpc.declare({ object: 'luci.shum', method: 'status' });
const callDoctor = rpc.declare({ object: 'luci.shum', method: 'doctor' });

return view.extend({
	load: function() {
		return Promise.all([
			callStatus().catch(function(error) {
				return { error: String(error), running: false, tg_stats: {} };
			}),
			callDoctor().catch(function() { return null; })
		]).then(function(values) {
			return { status: values[0], doctor: values[1] };
		});
	},

	render: function(loaded) {
		const data = (loaded && loaded.status) ? loaded.status : (loaded || {});
		const doc = loaded && loaded.doctor;
		const tr = (i18n && typeof i18n.tr === 'function') ? i18n.tr.bind(i18n) : function(s) { return _(s); };
		const root = E('div', { 'class': 'cbi-map shum-status-wrap' });

		function fmtBytes(n) {
			const v = Number(n) || 0;
			if (v >= 1048576) return (v / 1048576).toFixed(2) + ' MiB';
			if (v >= 1024) return (v / 1024).toFixed(1) + ' KiB';
			return v + ' B';
		}

		function setPill(el, kind, text) {
			const cls = kind === 'ok' ? 'shum-pill-ok' : (kind === 'off' ? 'shum-pill-off' : (kind === 'warn' ? 'shum-pill-warn' : 'shum-pill-muted'));
			el.className = 'shum-pill ' + cls;
			el.textContent = text;
		}

		function makeLine(label) {
			const val = E('strong', {}, '-');
			const row = E('div', { 'class': 'shum-card-line' }, [
				E('span', { 'class': 'shum-card-label' }, label),
				val
			]);
			return { row: row, val: val };
		}

		const extraCss = '.shum-status-wrap { padding-bottom: 1.5rem; margin-bottom: 0.75rem; }\n.shum-status-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 0.9rem; margin: 0.75rem 0 1.35rem; }';
		const styles = (i18n && typeof i18n.commonStyles === 'function') ? i18n.commonStyles(extraCss) : E('style', {}, extraCss);

		const svcPill = E('span', {}, '');
		const svcVer = makeLine(tr('Version'));
		const svcFw4 = makeLine('fw4');
		const svcNfq = makeLine('nfqws2');
		const svcTg = makeLine('tg_proxy');
		const cardService = E('section', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('Service & Runtime')),
					svcPill
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
					svcVer.row, svcFw4.row, svcNfq.row, svcTg.row
				])
			])
		]);

		const dpiPill = E('span', {}, '');
		const dpiPreset = makeLine(tr('Preset'));
		const dpiIp = makeLine(tr('IP set mode'));
		const dpiGf = makeLine(tr('Game filter'));
		const cardDpi = E('section', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('DPI Configuration')),
					dpiPill
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
					dpiPreset.row, dpiIp.row, dpiGf.row
				])
			])
		]);

		const tgPill = E('span', {}, '');
		const tgSess = makeLine(tr('Active / Total'));
		const tgPassErr = makeLine(tr('Passthrough / Errors'));
		const tgTraffic = makeLine(tr('Traffic (in / out)'));
		const cardTg = E('section', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('Telegram Proxy')),
					tgPill
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
					tgSess.row, tgPassErr.row, tgTraffic.row
				])
			])
		]);

		const trPill = E('span', {}, '');
		const trWs = makeLine('ws / front');
		const trCf = makeLine('cf_ws / cf_h2');
		const trTcp = makeLine('tcp fallback');
		const trRedial = makeLine(tr('Redials / Stale'));
		const trH2Mask = makeLine(tr('H2 req / Masked'));
		const trTopCf = makeLine(tr('Top CF domains'));
		const cardTransports = E('section', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('Telegram Transports')),
					trPill
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
					trWs.row, trCf.row, trTcp.row, trRedial.row, trH2Mask.row, trTopCf.row
				])
			])
		]);

		const docPill = E('span', {}, '');
		const docNfq = makeLine('nfqws2 / nft');
		const docQueue = makeLine(tr('nfqueue'));
		const docOffload = makeLine(tr('Flow Offloading'));
		const warnBanner = E('p', { 'class': 'alert-message warning', style: 'display: none;' }, '');
		const cardDoctor = E('section', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('Diagnostics (Doctor)')),
					docPill
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
					docNfq.row, docQueue.row, docOffload.row
				])
			])
		]);
		function renderDoctor(d) {
			if (!d) {
				setPill(docPill, 'muted', tr('Unknown'));
				return;
			}
			const hasWarn = Array.isArray(d.warnings) && d.warnings.length > 0;
			setPill(docPill, d.ok && !hasWarn ? 'ok' : (hasWarn ? 'warn' : 'off'), d.ok && !hasWarn ? tr('Healthy') : tr('Attention'));
			docNfq.val.textContent = (d.nfqws2_ok ? 'OK' : 'FAIL') + ' / ' + (d.nft_ok ? 'OK' : 'FAIL');
			docQueue.val.textContent = d.nfqueue_ready ? tr('Active') : tr('Inactive');
			docOffload.val.textContent = d.flow_offloading_active ? tr('Enabled (may bypass DPI)') : tr('Off');
			if (hasWarn) {
				warnBanner.style.display = '';
				warnBanner.textContent = d.warnings.join(' | ');
			} else {
				warnBanner.style.display = 'none';
				warnBanner.textContent = '';
			}
		}
		renderDoctor(doc);

		const errBanner = E('p', { 'class': 'alert-message', style: 'display: none;' }, '');
		const dcCountPill = E('span', { 'class': 'shum-pill shum-pill-muted' }, '');
		const dcBody = E('tbody', {}, []);
		const dcCard = E('section', { 'class': 'shum-card', style: 'margin-bottom: 1.25rem; display: none;' }, [
			E('div', { 'class': 'shum-card-head' }, [
				E('h4', { 'class': 'shum-card-title' }, tr('Telegram per-DC stats')),
				dcCountPill
			]),
			E('table', { 'class': 'table', style: 'margin: 0.25rem 0 0;' }, [ dcBody ])
		]);

		// Samples live only in this tab. The daemon keeps a bounded list of decisions.
		const graph = E('canvas', { width: 900, height: 110, 'aria-hidden': 'true',
			style: 'width:100%;height:88px;display:block;margin:.5rem 0' });
		const speeds = E('div', { style: 'display:flex;flex-wrap:wrap;gap:1.5rem;font-variant-numeric:tabular-nums' });
		const mode = E('span', {});
		const health = E('div', { style: 'display:flex;gap:.45rem 1.4rem;flex-wrap:wrap' });
		const history = E('ol', { style:'padding-left:1.4rem;margin:.5rem 0' });
		const details = E('details', {}, [
			E('summary', { style:'cursor:pointer;margin-top:.6rem' }, tr('Recent adjustments')), history
		]);
		const performanceCard = E('section', { 'class':'shum-card', style:'margin-top:.9rem' }, [
			E('div', { 'class':'shum-card-head' }, [
				E('h4', { 'class':'shum-card-title' }, tr('Telegram performance')), mode
			]), speeds, graph, health, details
		]);
		const colors = [ '#0d9488', '#5584db' ];
		const reasons = {
			normal: tr('Normal load'), memory: tr('Low memory'), cpu: tr('High CPU load'),
			recovering: tr('Restoring speed'), manual: tr('Fixed profile'), unknown: tr('Resource data unavailable')
		};
		let previous = null;
		const samples = [];
		function updatePerformance(stats, running) {
			const p = stats.performance || {};
			performanceCard.style.display = running && p.mode ? '' : 'none';
			if (!running || !p.mode) {
				previous = null;
				samples.length = 0;
				return;
			}
			const now = Date.now();
			const down = Number(stats.bytes_out || 0), up = Number(stats.bytes_in || 0);
			const dt = previous && (now - previous.time) / 1000;
			let rates = null;
			if (previous && dt > 0 && dt < 15 && down >= previous.down && up >= previous.up) {
				rates = [ (down - previous.down) / dt / 1000000, (up - previous.up) / dt / 1000000 ];
				samples.push(rates);
				if (samples.length > 60) samples.shift();
			} else {
				samples.length = 0;
			}
			previous = { time: now, down: down, up: up };
			const labels = [ '↓ ' + tr('Download'), '↑ ' + tr('Upload') ];
			speeds.replaceChildren(...labels.map(function(label, i) {
				return E('strong', { style:'border-bottom:3px solid ' + colors[i] + ';padding:.5rem 0 .25rem' },
					label + '  ' + (rates ? rates[i].toFixed(2) + ' ' + tr('MB/s') : '—'));
			}));
			const ctx = graph.getContext && graph.getContext('2d');
			if (ctx) {
				ctx.clearRect(0, 0, graph.width, graph.height);
				const peak = samples.reduce(function(max, pair) { return Math.max(max, pair[0], pair[1]); }, 0.01);
				colors.forEach(function(color, i) {
					ctx.beginPath();
					ctx.lineWidth = 3;
					ctx.strokeStyle = color;
					samples.forEach(function(pair, n) {
						const x = (60 - samples.length + n) * graph.width / 59;
						const y = graph.height - 4 - pair[i] * (graph.height - 9) / peak;
						if (n) ctx.lineTo(x, y); else ctx.moveTo(x, y);
					});
					ctx.stroke();
				});
			}
			const names = { auto: tr('Automatic'), balanced: tr('Balanced'), economy: tr('Economy'), extreme: tr('Extreme') };
			setPill(mode, ['cpu','memory','unknown'].includes(p.reason) ? 'warn' : 'ok', names[p.mode] || p.mode);
			const summary = [
				reasons[p.reason] || '—',
				'CPU ' + (p.cpu_percent == null ? '—' : p.cpu_percent + '%'),
				tr('Available RAM') + ' ' + (p.available_mib == null ? '—' : p.available_mib + ' ' + tr('MiB'))
			];
			if (stats.ws_bulk_sessions) {
				summary.push(tr('Large WebSocket transfers since startup') + '  ↓ ' +
					fmtBytes(stats.ws_bulk_download_bytes) + '  ↑ ' + fmtBytes(stats.ws_bulk_upload_bytes));
			}
			if (stats.h2_requests) {
				summary.push(tr('HTTP/2 limit') + ' ' + p.pipeline + ' / ' + p.ceiling);
				summary.push(tr('Last response / queue (ms)') + ' ' + (stats.h2_first_response_ms || 0) + ' / ' + (stats.h2_queue_ms || 0));
			}
			health.replaceChildren(...summary.map(function(text) { return E('span', {}, text); }));
			const changes = (p.changes || []).slice(-10).reverse();
			details.style.display = changes.length ? '' : 'none';
			history.replaceChildren(...changes.map(function(item) {
				return E('li', {}, new Date(item.timestamp * 1000).toLocaleTimeString() + ' · ' +
					(reasons[item.reason] || '—') + ' · ' + tr('HTTP/2 limit') + ' ' + item.pipeline);
			}));
		}

		root.replaceChildren(
			styles,
			E('h2', {}, tr('Shum status')),
			errBanner,
			warnBanner,
			performanceCard,
			E('div', { 'class': 'shum-status-cards' }, [ cardService, cardDpi, cardTg, cardTransports, cardDoctor ]),
			dcCard
		);

		let lastDcKeys = '';
		const dcCellMap = {};

		const update = function(val) {
			const value = val || {};
			const stats = value.tg_stats || {};
			updatePerformance(stats, value.tg_proxy_running);

			setPill(svcPill, value.running ? 'ok' : 'off', value.running ? tr('Running') : tr('Stopped'));
			svcVer.val.textContent = value.version || tr('unknown');
			svcFw4.val.textContent = value.fw4_active ? tr('Active') : tr('Inactive');
			svcNfq.val.textContent = value.nfqws2_running ? (tr('Running') + ' (PID ' + (value.nfqws2_pid || '?') + ')') : tr('Stopped');
			svcTg.val.textContent = value.tg_proxy_running ? tr('Running') : tr('Stopped');

			const gfText = value.game_filter && value.game_filter !== 'disabled' ? String(value.game_filter) : tr('disabled');
			const ipText = value.ipset_mode && value.ipset_mode !== 'none' ? String(value.ipset_mode) : tr('none');
			setPill(dpiPill, value.nfqws2_running ? 'ok' : 'muted', value.nfqws2_running ? tr('Active') : tr('Idle'));
			dpiPreset.val.textContent = value.preset || tr('unknown');
			dpiIp.val.textContent = ipText;
			dpiGf.val.textContent = gfText;

			setPill(tgPill, value.tg_proxy_running ? 'ok' : 'off', value.tg_proxy_running ? tr('Running') : tr('Stopped'));
			tgSess.val.textContent = (stats.active_connections || 0) + ' / ' + (stats.intercepted || 0);
			tgPassErr.val.textContent = (stats.passthrough || 0) + ' / ' + (stats.errors || 0);
			tgTraffic.val.textContent = fmtBytes(stats.bytes_in) + ' / ' + fmtBytes(stats.bytes_out);

			setPill(trPill, 'muted', 'pool ' + (stats.pool_hits || 0));
			trWs.val.textContent = (stats.ws_connections || 0) + ' / ' + (stats.front || 0);
			trCf.val.textContent = (stats.cf_ws || 0) + ' / ' + (stats.cf_h2 || 0);
			trTcp.val.textContent = String(stats.tcp_fallback || 0);
			trRedial.val.textContent = (stats.upstream_redials || 0) + ' / ' + (stats.pool_stale || 0);
			trH2Mask.val.textContent = (stats.h2_requests || 0) + ' / ' + (stats.masked || 0);
			const topCf = Array.isArray(stats.top_cf_domains) ? stats.top_cf_domains : [];
			trTopCf.val.textContent = topCf.length > 0
				? topCf.map(function(p) { return Array.isArray(p) ? (p[0] + ' (' + p[1] + 'ms)') : String(p); }).join(', ')
				: '-';

			if (value.error) {
				errBanner.style.display = '';
				errBanner.textContent = String(value.error);
			} else {
				errBanner.style.display = 'none';
				errBanner.textContent = '';
			}

			const perDc = stats.per_dc || {};
			const dcKeys = Object.keys(perDc).sort(function(a, b) { return Number(a) - Number(b); });
			if (dcKeys.length === 0) {
				dcCard.style.display = 'none';
				lastDcKeys = '';
				return;
			}
			dcCard.style.display = '';
			const keySig = dcKeys.join(',');
			if (keySig !== lastDcKeys) {
				lastDcKeys = keySig;
				dcCountPill.textContent = dcKeys.length + ' DC';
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
					const c0 = E('td', {}, String((perDc[dc] && perDc[dc].connections) || 0));
					const c1 = E('td', {}, fmtBytes(perDc[dc] && perDc[dc].bytes_in));
					const c2 = E('td', {}, fmtBytes(perDc[dc] && perDc[dc].bytes_out));
					const c3 = E('td', {}, String((perDc[dc] && perDc[dc].errors) || 0));
					dcCellMap[dc] = [ c0, c1, c2, c3 ];
					dcRows.push(E('tr', {}, [ E('td', {}, 'DC ' + String(dc)), c0, c1, c2, c3 ]));
				});
				dcBody.replaceChildren.apply(dcBody, dcRows);
			} else {
				dcKeys.forEach(function(dc) {
					const d = perDc[dc] || {};
					const cells = dcCellMap[dc];
					if (cells) {
						cells[0].textContent = String(d.connections || 0);
						cells[1].textContent = fmtBytes(d.bytes_in);
						cells[2].textContent = fmtBytes(d.bytes_out);
						cells[3].textContent = String(d.errors || 0);
					}
				});
			}
		};

		update(data || {});
		const pollFn = function() {
			if (typeof document !== 'undefined' && root.isConnected === false) {
				poll.remove(pollFn);
				return Promise.resolve();
			}
			if (typeof document !== 'undefined' && document.hidden === true)
				return Promise.resolve();
			return callStatus().then(update).catch(function(error) { update({ error: String(error), tg_stats: {} }); });
		};
		poll.add(pollFn, 5);
		poll.start();
		return root;
	}
});
