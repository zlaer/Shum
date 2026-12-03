'require view';
'require rpc';
'require uci';
'require view.shum.i18n as i18n';

const callTestPresets = rpc.declare({ object: 'luci.shum', method: 'test_presets' });
const callTestStatus = rpc.declare({ object: 'luci.shum', method: 'test_status' });
const callStatus = rpc.declare({ object: 'luci.shum', method: 'status' });

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('shum').catch(function() { return {}; }),
			callTestStatus().catch(function() { return null; })
		]).then(function(values) {
			const preset = uci.get('shum', 'zapret', 'preset') || 'general';
			return { currentPreset: String(preset), state: values[1] };
		});
	},

	render: function(data) {
		const tr = (i18n && typeof i18n.tr === 'function') ? i18n.tr.bind(i18n) : function(s) { return _(s); };
		let activePreset = (data && data.currentPreset) ? String(data.currentPreset) : 'general';
		let pollTimer = null;
		let isRunning = false;

		const styles = E('style', {}, [
			'.shum-tester-wrap { padding-bottom: 1.5rem; margin-bottom: 0.75rem; }',
			'.shum-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 0.9rem; margin: 0.75rem 0 1.15rem; }',
			'.shum-card { border: 1px solid rgba(127,127,127,0.24); border-radius: 8px; padding: 0.95rem 1.05rem; background: rgba(127,127,127,0.05); display: flex; flex-direction: column; justify-content: space-between; gap: 0.65rem; }',
			'.shum-card-top1 { border-color: rgba(34,197,94,0.48); background: rgba(34,197,94,0.05); }',
			'.shum-card-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; }',
			'.shum-card-title { font-size: 1rem; font-weight: 600; margin: 0; }',
			'.shum-card-meta { font-size: 0.87rem; line-height: 1.45; opacity: 0.9; }',
			'.shum-card-line { display: flex; justify-content: space-between; gap: 0.5rem; padding: 0.14rem 0; }',
			'.shum-card-label { opacity: 0.72; }',
			'.shum-pill { font-size: 0.78rem; font-weight: 600; padding: 0.18rem 0.55rem; border-radius: 999px; white-space: nowrap; }',
			'.shum-pill-ok { background: rgba(34,197,94,0.16); color: #16a34a; border: 1px solid rgba(34,197,94,0.35); }',
			'.shum-pill-off { background: rgba(239,68,68,0.14); color: #dc2626; border: 1px solid rgba(239,68,68,0.32); }',
			'.shum-pill-muted { background: rgba(127,127,127,0.14); color: inherit; opacity: 0.82; border: 1px solid rgba(127,127,127,0.28); }',
			'.shum-targets-wrap { display: flex; flex-wrap: wrap; gap: 0.35rem; margin-top: 0.25rem; }',
			'.shum-target-chip { font-size: 0.74rem; padding: 0.12rem 0.42rem; border-radius: 6px; white-space: nowrap; }',
			'.shum-card-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }',
			'.shum-progress-track { height: 6px; border-radius: 999px; background: rgba(127,127,127,0.2); overflow: hidden; margin-top: 0.25rem; }',
			'.shum-progress-fill { height: 100%; width: 0%; background: #16a34a; transition: width 0.25s ease; }',
			'.shum-table-wrap { overflow-x: auto; }'
		].join('\n'));

		const statusPill = E('span', { 'class': 'shum-pill shum-pill-muted' }, tr('Ready'));
		const activeBadge = E('span', { 'class': 'shum-pill shum-pill-muted' }, tr('Current preset: ') + activePreset);
		const progressMsg = E('div', { 'class': 'shum-card-meta' }, tr('Click Start test to benchmark all presets against YouTube, Video CDN, and Discord.'));
		const progressFill = E('div', { 'class': 'shum-progress-fill' });
		const progressTrack = E('div', { 'class': 'shum-progress-track', style: 'display: none;' }, [ progressFill ]);
		const startBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply' }, tr('Start test'));
		const applyStatus = E('span', { 'class': 'shum-tester-apply-msg', style: 'font-size: 0.84rem; opacity: 0.88;' }, '');

		const topSectionTitle = E('h3', { style: 'margin: 1rem 0 0.25rem; display: none;' }, tr('Top 3 Best Configs'));
		const topGrid = E('div', { 'class': 'shum-cards', style: 'display: none;' });
		const allCard = E('section', { 'class': 'shum-card', style: 'display: none; margin-bottom: 1.25rem;' });

		let lastState = data && data.state;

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
				.then(function() { return waitUntilRunning(10); })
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

			renderTop3(st.top3 || []);
			renderAllTable(st.results || []);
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
			callTestPresets().then(function(res) {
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
			E('div', { 'class': 'shum-card-actions' }, [ startBtn, applyStatus ])
		]);

		return E('div', { 'class': 'cbi-map shum-tester-wrap' }, [
			styles,
			E('h2', {}, tr('Preset Auto-Tester')),
			controlCard,
			topSectionTitle,
			topGrid,
			allCard
		]);
	}
});
