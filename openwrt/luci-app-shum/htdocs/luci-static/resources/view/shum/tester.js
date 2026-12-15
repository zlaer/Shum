'require view';
'require rpc';
'require uci';
'require view.shum.i18n as i18n';

const callTestPresets = rpc.declare({ object: 'luci.shum', method: 'test_presets', params: [ 'extra_host', 'timeout_ms' ] });
const callTestStatus = rpc.declare({ object: 'luci.shum', method: 'test_status' });
const callTestTg = rpc.declare({ object: 'luci.shum', method: 'test_tg', params: [ 'dc', 'timeout_ms' ] });
const callTgTestStatus = rpc.declare({ object: 'luci.shum', method: 'tg_test_status' });
const callProbeHost = rpc.declare({ object: 'luci.shum', method: 'probe_host', params: [ 'host', 'timeout_ms' ] });
const callGetList = rpc.declare({ object: 'luci.shum', method: 'get_list', params: [ 'name' ] });
const callSaveList = rpc.declare({ object: 'luci.shum', method: 'save_list', params: [ 'name', 'content' ] });
const callStatus = rpc.declare({ object: 'luci.shum', method: 'status' });

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('shum').catch(function() { return {}; }),
			callTestStatus().catch(function() { return null; }),
			callTgTestStatus().catch(function() { return null; })
		]).then(function(values) {
			const preset = uci.get('shum', 'zapret', 'preset') || 'general';
			return { currentPreset: String(preset), state: values[1], tgState: values[2] };
		});
	},

	render: function(data) {
		const tr = (i18n && typeof i18n.tr === 'function') ? i18n.tr.bind(i18n) : function(s) { return _(s); };
		let activePreset = (data && data.currentPreset) ? String(data.currentPreset) : 'general';
		let pollTimer = null;
		let isRunning = false;

		const extraCss = [
			'.shum-tester-wrap { padding-bottom: 1.5rem; margin-bottom: 0.75rem; }',
			'.shum-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 0.9rem; margin: 0.75rem 0 1.15rem; }',
			'.shum-card-top1 { border-color: rgba(34,197,94,0.48); background: rgba(34,197,94,0.05); }',
			'.shum-targets-wrap { display: flex; flex-wrap: wrap; gap: 0.35rem; margin-top: 0.25rem; }',
			'.shum-target-chip { font-size: 0.74rem; padding: 0.12rem 0.42rem; border-radius: 6px; white-space: nowrap; }',
			'.shum-progress-track { height: 6px; border-radius: 999px; background: rgba(127,127,127,0.2); overflow: hidden; margin-top: 0.25rem; }',
			'.shum-progress-fill { height: 100%; width: 0%; background: #16a34a; transition: width 0.25s ease; }'
		].join('\n');
		const styles = (i18n && typeof i18n.commonStyles === 'function') ? i18n.commonStyles(extraCss) : E('style', {}, extraCss);

		const statusPill = E('span', { 'class': 'shum-pill shum-pill-muted' }, tr('Ready'));
		const activeBadge = E('span', { 'class': 'shum-pill shum-pill-muted' }, tr('Current preset: ') + activePreset);
		const progressMsg = E('div', { 'class': 'shum-card-meta' }, tr('Click Start test to benchmark all presets against YouTube, Video CDN, and Discord.'));
		const progressFill = E('div', { 'class': 'shum-progress-fill' });
		const progressTrack = E('div', { 'class': 'shum-progress-track', style: 'display: none;' }, [ progressFill ]);
		const extraHostInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': tr('Custom target host (optional, e.g. rutracker.org)'),
			'style': 'min-width: 15rem;'
		});
		const timeoutSelect = E('select', { 'class': 'cbi-input-select', 'style': 'width: auto;' }, [
			E('option', { 'value': '2000' }, '2000 ' + tr('ms')),
			E('option', { 'value': '3500', 'selected': 'selected' }, '3500 ' + tr('ms')),
			E('option', { 'value': '5000' }, '5000 ' + tr('ms'))
		]);
		const startBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply' }, tr('Start test'));
		const applyStatus = E('span', { 'class': 'shum-tester-apply-msg', style: 'font-size: 0.84rem; opacity: 0.88;' }, '');

		const topSectionTitle = E('h3', { style: 'margin: 1rem 0 0.25rem; display: none;' }, tr('Top 3 Best Configs'));
		const topGrid = E('div', { 'class': 'shum-cards', style: 'display: none;' });
		const allCard = E('section', { 'class': 'shum-card', style: 'display: none; margin-bottom: 1.25rem;' });

		let lastState = data && data.state;
		let lastRenderSig = '';
		let rootWrap = null;

		function waitUntilRunning(remaining) {
			return callStatus().then(function(st) {
				if ((st && st.running) || remaining <= 0)
					return st;
				return new Promise(function(resolve) {
					setTimeout(function() {
						resolve(waitUntilRunning(remaining - 1));
					}, 700);
				});
			}).catch(function() {
				if (remaining <= 0) return null;
				return new Promise(function(resolve) {
					setTimeout(function() {
						resolve(waitUntilRunning(remaining - 1));
					}, 700);
				});
			});
		}

		function applyPresetChoice(presetId, btn) {
			btn.disabled = true;
			applyStatus.textContent = tr('Applying...') + ' ' + presetId;
			Promise.resolve()
				.then(function() {
					uci.set('shum', 'zapret', 'preset', presetId);
					return uci.save();
				})
				.then(function() { return uci.apply(); })
				.then(function() {
					const enabled = String(uci.get('shum', 'global', 'enabled') || '0');
					return enabled === '1' ? waitUntilRunning(10) : null;
				})
				.then(function() {
					activePreset = presetId;
					activeBadge.textContent = tr('Current preset: ') + activePreset;
					applyStatus.textContent = tr('Applied') + ': ' + presetId;
					if (lastState)
						renderState(lastState);
				})
				.catch(function(err) {
					applyStatus.textContent = String(err);
				})
				.finally(function() {
					btn.disabled = false;
				});
		}

		function makeTargetChip(t) {
			const detail = t.ok ? ((t.status_code || 200) + ' ' + t.latency_ms + tr('ms')) : tr(t.error || 'timeout');
			const cls = 'shum-target-chip ' + (t.ok ? 'shum-pill-ok' : 'shum-pill-off');
			return E('span', { 'class': cls, title: String(t.host || '') }, String(t.label || t.id) + ': ' + detail);
		}

		function renderTop3(top3) {
			if (!Array.isArray(top3) || top3.length === 0) {
				topSectionTitle.style.display = 'none';
				topGrid.style.display = 'none';
				topGrid.replaceChildren();
				return;
			}
			topSectionTitle.style.display = '';
			topGrid.style.display = 'grid';

			const cards = top3.map(function(item, idx) {
				const isCurrent = item.id === activePreset;
				const scoreCls = (item.passed > 0 && item.passed === item.total) ? 'shum-pill-ok' : (item.passed > 0 ? 'shum-pill-muted' : 'shum-pill-off');
				const btn = E('button', {
					'class': 'btn cbi-button ' + (isCurrent ? 'cbi-button-neutral' : 'cbi-button-apply')
				}, isCurrent ? tr('Active preset') : tr('Apply preset'));
				if (isCurrent)
					btn.disabled = true;
				btn.addEventListener('click', function(ev) {
					ev.preventDefault();
					applyPresetChoice(item.id, btn);
				});

				const chips = (item.targets || []).map(makeTargetChip);
				const cardCls = 'shum-card' + (idx === 0 && item.passed > 0 ? ' shum-card-top1' : '');

				return E('section', { 'class': cardCls }, [
					E('div', {}, [
						E('div', { 'class': 'shum-card-head' }, [
							E('h4', { 'class': 'shum-card-title' }, '#' + (item.rank || (idx + 1)) + ' • ' + String(item.name || item.id)),
							E('span', { 'class': 'shum-pill ' + scoreCls }, String(item.passed) + '/' + String(item.total))
						]),
						E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.45rem;' }, [
							E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, 'ID'), E('strong', {}, String(item.id)) ]),
							E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('Average latency')), E('strong', {}, item.passed > 0 ? (String(item.avg_latency_ms) + ' ' + tr('ms')) : '-') ])
						]),
						E('div', { 'class': 'shum-targets-wrap' }, chips)
					]),
					E('div', { 'class': 'shum-card-actions' }, [ btn ])
				]);
			});
			topGrid.replaceChildren.apply(topGrid, cards);
		}

		function renderAllTable(results) {
			if (!Array.isArray(results) || results.length === 0) {
				allCard.style.display = 'none';
				allCard.replaceChildren();
				return;
			}
			allCard.style.display = 'flex';
			const rows = [
				E('tr', {}, [
					E('th', {}, tr('Rank')),
					E('th', {}, tr('Preset')),
					E('th', {}, tr('Score')),
					E('th', {}, tr('Average latency')),
					E('th', {}, tr('Targets')),
					E('th', {}, '')
				])
			];
			results.forEach(function(item) {
				const isCurrent = item.id === activePreset;
				const applyBtn = E('button', {
					'class': 'btn cbi-button ' + (isCurrent ? 'cbi-button-neutral' : 'cbi-button-action')
				}, isCurrent ? tr('Active preset') : tr('Apply preset'));
				if (isCurrent)
					applyBtn.disabled = true;
				applyBtn.addEventListener('click', function(ev) {
					ev.preventDefault();
					applyPresetChoice(item.id, applyBtn);
				});

				rows.push(E('tr', {}, [
					E('td', {}, '#' + String(item.rank || '-')),
					E('td', {}, [ E('strong', {}, String(item.name || item.id)), E('div', { style: 'font-size: 0.78rem; opacity: 0.7;' }, String(item.id)) ]),
					E('td', {}, String(item.passed) + '/' + String(item.total)),
					E('td', {}, item.passed > 0 ? (String(item.avg_latency_ms) + ' ' + tr('ms')) : '-'),
					E('td', {}, E('div', { 'class': 'shum-targets-wrap' }, (item.targets || []).map(makeTargetChip))),
					E('td', {}, applyBtn)
				]));
			});

			allCard.replaceChildren(
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('All Tested Presets')),
					E('span', { 'class': 'shum-pill shum-pill-muted' }, String(results.length))
				]),
				E('div', { 'class': 'shum-table-wrap' }, [
					E('table', { 'class': 'table', style: 'margin: 0;' }, [ E('tbody', {}, rows) ])
				])
			);
		}

		function renderState(st) {
			lastState = st;
			if (!st)
				return;
			if (st.current_active_preset) {
				activePreset = String(st.current_active_preset);
				activeBadge.textContent = tr('Current preset: ') + activePreset;
			}

			const completed = Number(st.completed || 0);
			const total = Number(st.total || 0);
			const state = String(st.state || 'idle');
			const active = Boolean(st.running) || state === 'running' || state === 'starting';

			isRunning = active;
			startBtn.disabled = active;

			if (active) {
				statusPill.className = 'shum-pill shum-pill-muted';
				statusPill.textContent = tr('Testing') + (total > 0 ? (' ' + completed + '/' + total) : '');
				progressTrack.style.display = '';
				progressFill.style.width = total > 0 ? Math.round((completed / total) * 100) + '%' : '5%';
				progressMsg.textContent = st.current_preset === 'discovering CDN'
					? tr('Discovering CDN...')
					: (st.current_preset ? (tr('Testing preset ') + String(st.current_preset) + ' (' + completed + '/' + total + ')') : tr('Testing...'));
			} else if (state === 'done') {
				statusPill.className = 'shum-pill shum-pill-ok';
				statusPill.textContent = tr('Done');
				progressTrack.style.display = '';
				progressFill.style.width = '100%';
				progressMsg.textContent = tr('Test completed: ') + String(completed || (st.results ? st.results.length : 0)) + tr(' presets checked');
			} else if (state === 'failed' || st.ok === false) {
				statusPill.className = 'shum-pill shum-pill-off';
				statusPill.textContent = tr('Failed');
				progressTrack.style.display = 'none';
				progressMsg.textContent = String(st.error || tr('Failed'));
			} else {
				statusPill.className = 'shum-pill shum-pill-muted';
				statusPill.textContent = tr('Ready');
				progressTrack.style.display = 'none';
			}

			const top3 = st.top3 || [];
			const results = st.results || [];
			const sig = activePreset + '|' + state + '|' + completed + '|' + top3.length + '|' + results.length;
			if (sig !== lastRenderSig) {
				lastRenderSig = sig;
				renderTop3(top3);
				renderAllTable(results);
			}
		}

		function stopPolling() {
			if (pollTimer) {
				clearTimeout(pollTimer);
				pollTimer = null;
			}
		}

		function pollTest(remaining) {
			stopPolling();
			pollTimer = setTimeout(function() {
				if (typeof document !== 'undefined' && rootWrap && rootWrap.isConnected === false) {
					stopPolling();
					return;
				}
				callTestStatus().then(function(st) {
					renderState(st);
					const active = Boolean(st && (st.running || st.state === 'running' || st.state === 'starting'));
					if (active && remaining > 0)
						pollTest(remaining - 1);
					else if (!active)
						stopPolling();
				}).catch(function(err) {
					if (remaining > 0)
						pollTest(remaining - 1);
					else {
						startBtn.disabled = false;
						progressMsg.textContent = String(err);
					}
				});
			}, 900);
		}

		startBtn.addEventListener('click', function(event) {
			event.preventDefault();
			if (isRunning)
				return;
			startBtn.disabled = true;
			progressTrack.style.display = '';
			progressFill.style.width = '3%';
			progressMsg.textContent = tr('Starting test...');
			statusPill.className = 'shum-pill shum-pill-muted';
			statusPill.textContent = tr('Testing');
			callTestPresets(extraHostInput.value.trim(), Number(timeoutSelect.value || 3500)).then(function(res) {
				if (res && res.ok === false && String(res.state || '') !== 'running') {
					startBtn.disabled = false;
					statusPill.className = 'shum-pill shum-pill-off';
					statusPill.textContent = tr('Failed');
					progressMsg.textContent = String(res.error || tr('Failed'));
					return;
				}
				pollTest(300);
			}).catch(function(err) {
				startBtn.disabled = false;
				statusPill.className = 'shum-pill shum-pill-off';
				statusPill.textContent = tr('Failed');
				progressMsg.textContent = String(err);
			});
		});

		if (lastState) {
			renderState(lastState);
			if (lastState.running || lastState.state === 'running' || lastState.state === 'starting')
				pollTest(300);
		}

		const controlCard = E('section', { 'class': 'shum-card' }, [
			E('div', { 'class': 'shum-card-head' }, [
				E('h4', { 'class': 'shum-card-title' }, tr('Preset Auto-Tester')),
				E('div', { style: 'display: flex; gap: 0.4rem; flex-wrap: wrap;' }, [ activeBadge, statusPill ])
			]),
			E('div', { 'class': 'shum-card-meta' }, tr('Tests all 22 nfqws2 strategies in an isolated queue without breaking active connections and ranks the top 3 configs.')),
			progressMsg,
			progressTrack,
			E('div', { 'class': 'shum-card-actions' }, [ extraHostInput, timeoutSelect, startBtn, applyStatus ])
		]);

		const probeHostInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': tr('Enter domain (e.g. youtube.com or rutracker.org)'),
			'style': 'min-width: 16rem;'
		});
		const probeBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button' }, tr('Check site'));
		const probeAddBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply', 'type': 'button', 'style': 'display:none;' }, tr('Add to list-general-user'));
		const probeOut = E('span', { style: 'font-size:0.86rem;opacity:0.9;' }, '');
		let lastProbeHost = '';
		probeAddBtn.addEventListener('click', function() {
			if (!lastProbeHost) return;
			probeAddBtn.disabled = true;
			callGetList('list-general-user').then(function(res) {
				const prev = String((res && res.content) || '');
				const lines = prev.split(/\r?\n/).filter(function(l) { return l.trim().length > 0; });
				if (!lines.some(function(l) { return l.trim().toLowerCase() === lastProbeHost.toLowerCase(); }))
					lines.push(lastProbeHost);
				return callSaveList('list-general-user', lines.join('\n') + '\n');
			}).then(function(r) {
				if (r && r.ok === false) {
					probeOut.textContent = String(r.error || tr('Error'));
					return;
				}
				probeAddBtn.style.display = 'none';
				probeOut.textContent = tr('Added!') + ' ' + lastProbeHost;
			}).catch(function(err) {
				probeOut.textContent = String(err);
			}).finally(function() {
				probeAddBtn.disabled = false;
			});
		});
		probeBtn.addEventListener('click', function() {
			const h = probeHostInput.value.trim();
			if (!h) return;
			probeBtn.disabled = true;
			probeAddBtn.style.display = 'none';
			probeOut.textContent = tr('Testing...');
			callProbeHost(h, 3500).then(function(rep) {
				if (!rep || rep.ok === false) {
					probeOut.textContent = String((rep && rep.error) || tr('Error'));
					return;
				}
				lastProbeHost = String(rep.host || h);
				const dText = tr('Direct') + ': ' + (rep.direct_ok ? ('OK ' + rep.direct_ms + tr('ms')) : (rep.direct_error || 'FAIL'));
				const sText = tr('Via Shum') + ': ' + (rep.shum_running ? (rep.shum_ok ? ('OK ' + rep.shum_ms + tr('ms')) : (rep.shum_error || 'FAIL')) : tr('Stopped'));
				probeOut.textContent = lastProbeHost + ' — ' + dText + ' | ' + sText;
				if (!rep.in_lists) probeAddBtn.style.display = '';
			}).catch(function(err) {
				probeOut.textContent = String(err);
			}).finally(function() {
				probeBtn.disabled = false;
			});
		});
		const probeCard = E('section', { 'class': 'shum-card', style: 'margin-top: 0.75rem;' }, [
			E('div', { 'class': 'shum-card-head' }, [
				E('h4', { 'class': 'shum-card-title' }, tr('Quick Site Check'))
			]),
			E('div', { 'class': 'shum-card-meta' }, tr('Tests direct connection vs active Shum bypass for a single host in ~2 seconds.')),
			E('div', { 'class': 'shum-card-actions' }, [ probeHostInput, probeBtn, probeAddBtn, probeOut ])
		]);

		const tgSelect = E('select', { 'class': 'cbi-input-select', 'style': 'width: auto;' }, [
			E('option', { 'value': '2', 'selected': 'selected' }, 'DC 2'),
			E('option', { 'value': '4' }, 'DC 4'),
			E('option', { 'value': '1' }, 'DC 1'),
			E('option', { 'value': '3' }, 'DC 3'),
			E('option', { 'value': '5' }, 'DC 5')
		]);
		const tgTestBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply', 'type': 'button' }, tr('Test Telegram transports'));
		const tgResetBtn = E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'type': 'button' }, tr('Reset CF auto-rotation (20 domains)'));
		const tgApplyBestBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button', 'style': 'display:none;' }, tr('Apply best CF domain'));
		const tgStatusMsg = E('span', { style: 'font-size:0.86rem;opacity:0.88;' }, '');
		const tgResultsWrap = E('div', { style: 'margin-top:0.45rem;' }, []);
		let tgBestDomain = null;
		let tgPollTimer = null;

		function applyCfDomain(domain, btn) {
			btn.disabled = true;
			tgStatusMsg.textContent = tr('Applying...');
			Promise.resolve().then(function() {
				uci.set('shum', 'tg_proxy', 'cf_proxy_domain', domain);
				return uci.save();
			}).then(function() {
				return uci.apply();
			}).then(function() {
				tgStatusMsg.style.color = '#16a34a';
				tgStatusMsg.textContent = domain ? (tr('Applied') + ': ' + domain) : tr('Done');
			}).catch(function(err) {
				tgStatusMsg.style.color = '#dc2626';
				tgStatusMsg.textContent = String(err);
			}).finally(function() {
				btn.disabled = false;
			});
		}

		tgResetBtn.addEventListener('click', function() { applyCfDomain('', tgResetBtn); });
		tgApplyBestBtn.addEventListener('click', function() {
			if (tgBestDomain) applyCfDomain(tgBestDomain, tgApplyBestBtn);
		});

		function renderTgReport(st) {
			if (!st) return;
			if (st.running) {
				tgTestBtn.disabled = true;
				tgStatusMsg.style.color = '';
				tgStatusMsg.textContent = tr('Testing...');
				return;
			}
			tgTestBtn.disabled = false;
			if (st.ok === false && st.error) {
				tgStatusMsg.style.color = '#dc2626';
				tgStatusMsg.textContent = String(st.error);
				return;
			}
			const rep = st.report;
			if (!rep) return;
			tgStatusMsg.style.color = '#16a34a';
			tgStatusMsg.textContent = tr('Done');
			tgBestDomain = rep.best_cf_domain || null;
			if (tgBestDomain) {
				tgApplyBestBtn.style.display = '';
				tgApplyBestBtn.textContent = tr('Apply best CF domain') + ' (' + tgBestDomain + ')';
			} else {
				tgApplyBestBtn.style.display = 'none';
			}

			const badges = [
				['Direct WS', rep.ws_ok],
				['Fronted WS', rep.front_ok],
				['CF H2', rep.cf_h2_ok],
				['CF WS', rep.cf_ws_ok]
			].map(function(pair) {
				return E('span', { 'class': 'shum-pill ' + (pair[1] ? 'shum-pill-ok' : 'shum-pill-off') }, pair[0] + ': ' + (pair[1] ? 'OK' : 'FAIL'));
			});

			const rows = [
				E('tr', {}, [ E('th', {}, 'Tier'), E('th', {}, tr('Targets')), E('th', {}, 'Status'), E('th', {}, tr('Average latency')) ])
			].concat((rep.items || []).map(function(item) {
				return E('tr', {}, [
					E('td', {}, String(item.tier || '')),
					E('td', {}, String(item.domain || item.target || '')),
					E('td', {}, item.ok ? E('span', { 'class': 'shum-pill shum-pill-ok' }, 'OK') : E('span', { 'class': 'shum-pill shum-pill-off', title: String(item.error || '') }, String(item.error || 'FAIL'))),
					E('td', {}, String(item.latency_ms || 0) + ' ' + tr('ms'))
				]);
			}));

			tgResultsWrap.replaceChildren(
				E('div', { style: 'display:flex;flex-wrap:wrap;gap:0.4rem;margin-bottom:0.6rem;' }, badges),
				E('div', { 'class': 'shum-table-wrap' }, [
					E('table', { 'class': 'table', style: 'margin:0;' }, [ E('tbody', {}, rows) ])
				])
			);
		}

		function pollTg(remaining) {
			if (tgPollTimer) clearTimeout(tgPollTimer);
			tgPollTimer = setTimeout(function() {
				if (typeof document !== 'undefined' && rootWrap && rootWrap.isConnected === false) {
					clearTimeout(tgPollTimer);
					tgPollTimer = null;
					return;
				}
				callTgTestStatus().then(function(st) {
					renderTgReport(st);
					if (st && st.running && remaining > 0) pollTg(remaining - 1);
				}).catch(function() {
					if (remaining > 0) pollTg(remaining - 1);
					else tgTestBtn.disabled = false;
				});
			}, 900);
		}

		tgTestBtn.addEventListener('click', function() {
			tgTestBtn.disabled = true;
			tgStatusMsg.style.color = '';
			tgStatusMsg.textContent = tr('Testing...');
			callTestTg(Number(tgSelect.value || 2), 3500).then(function(res) {
				if (res && res.ok === false && !res.running) {
					tgTestBtn.disabled = false;
					tgStatusMsg.style.color = '#dc2626';
					tgStatusMsg.textContent = String(res.error || tr('Failed'));
					return;
				}
				pollTg(60);
			}).catch(function(err) {
				tgTestBtn.disabled = false;
				tgStatusMsg.style.color = '#dc2626';
				tgStatusMsg.textContent = String(err);
			});
		});

		const tgCard = E('section', { 'class': 'shum-card', style: 'margin-top: 0.75rem;' }, [
			E('div', { 'class': 'shum-card-head' }, [
				E('h4', { 'class': 'shum-card-title' }, tr('Telegram Transport Tester'))
			]),
			E('div', { 'class': 'shum-card-meta' }, tr('Benchmarks direct WS, domain fronting, Cloudflare H2 and Cloudflare WS to find the best fallback domain.')),
			E('div', { 'class': 'shum-card-actions' }, [ tgSelect, tgTestBtn, tgApplyBestBtn, tgResetBtn, tgStatusMsg ]),
			tgResultsWrap
		]);

		if (data && data.tgState) {
			renderTgReport(data.tgState);
			if (data.tgState.running)
				pollTg(60);
		}

		rootWrap = E('div', { 'class': 'cbi-map shum-tester-wrap' }, [
			styles,
			E('h2', {}, tr('Preset Auto-Tester')),
			controlCard,
			probeCard,
			topSectionTitle,
			topGrid,
			allCard,
			tgCard
		]);
		return rootWrap;
	}
});
