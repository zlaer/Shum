'require view';
'require rpc';
'require view.shum.i18n as i18n';

const getLogs = rpc.declare({ object: 'luci.shum', method: 'logs' });
const sources = [ 'all', 'shumd', 'nfqws2', 'tg', 'logread' ];

return view.extend({
	load: function() {
		return getLogs({ source: 'all', limit: 100 }).then(function(data) { return data || { lines: [] }; })
			.catch(function(error) { return { lines: [], error: String(error) }; });
	},

	render: function(data) {
		const tr = (i18n && typeof i18n.tr === 'function') ? i18n.tr.bind(i18n) : function(s) { return _(s); };
		const lines = (data && data.lines) || [];

		const extraCss = [
			'.shum-logs-wrap { padding-bottom: 1.5rem; margin-bottom: 0.75rem; }',
			'.shum-logs-stack { display: flex; flex-direction: column; gap: 0.9rem; margin: 0.75rem 0 1.45rem; }',
			'.shum-log-controls { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 0.75rem; }',
			'.shum-log-field { display: flex; flex-direction: column; gap: 0.25rem; }',
			'.shum-log-field label { font-size: 0.82rem; opacity: 0.78; font-weight: 600; }',
			'.shum-log-output { max-height: 62vh; overflow: auto; margin: 0; padding: 0.75rem 0.85rem; border-radius: 6px; border: 1px solid rgba(127,127,127,0.2); background: rgba(127,127,127,0.06); font-family: monospace; font-size: 0.83rem; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }'
		].join('\n');
		const styles = (i18n && typeof i18n.commonStyles === 'function') ? i18n.commonStyles(extraCss) : E('style', {}, extraCss);

		const source = E('select', { 'class': 'cbi-input-select', 'aria-label': tr('Log source') }, sources.map(function(value) {
			return E('option', { value: value }, value);
		}));
		const limit = E('input', { 'class': 'cbi-input-text', type: 'number', min: '0', max: '10000', value: '100', style: 'width: 7.5rem;', 'aria-label': tr('Line limit') });
		const searchInput = E('input', { 'class': 'cbi-input-text', type: 'text', placeholder: tr('Search logs...'), style: 'min-width: 12rem;' });
		const autoCheckbox = E('input', { type: 'checkbox' });
		const autoLabel = E('label', { style: 'display:flex;align-items:center;gap:0.35rem;font-size:0.86rem;cursor:pointer;' }, [ autoCheckbox, E('span', {}, tr('Auto-refresh')) ]);
		const refresh = E('button', { 'class': 'btn cbi-button cbi-button-action' }, tr('Refresh'));
		const countPill = E('span', { 'class': 'shum-pill shum-pill-muted' }, '');
		const message = E('div', { 'class': 'alert-message', style: (data && data.error) ? '' : 'display: none;' }, (data && data.error) ? String(data.error) : '');
		const output = E('pre', { 'class': 'shum-log-output' }, []);
		let allLines = Array.isArray(lines) ? lines : [];
		let logsRoot = null;
		let autoTimer = null;

		function renderLines(arr) {
			allLines = Array.isArray(arr) ? arr : [];
			const q = String(searchInput.value || '').trim().toLowerCase();
			const list = q ? allLines.filter(function(l) { return String(l).toLowerCase().indexOf(q) !== -1; }) : allLines;
			countPill.textContent = list.length + ' ' + tr('lines');
			if (list.length === 0) {
				output.textContent = '';
				output.replaceChildren(E('div', { style: 'opacity: 0.65;' }, tr('No log entries')));
				return;
			}
			if (output.children && output.children.length > 0)
				output.replaceChildren();
			output.textContent = list.join('\n');
		}
		renderLines(allLines);
		searchInput.addEventListener('input', function() { renderLines(allLines); });

		function loadLogs() {
			const rawVal = String(limit.value || '').trim();
			const parsed = rawVal === '' ? 100 : Number(rawVal);
			const count = isNaN(parsed) ? 100 : Math.max(0, Math.min(10000, parsed));
			refresh.disabled = true;
			countPill.textContent = tr('Loading...');
			return getLogs({ source: source.value || 'all', limit: count }).then(function(result) {
				renderLines((result && result.lines) || []);
				message.style.display = 'none';
				message.textContent = '';
			}).catch(function(error) {
				countPill.textContent = tr('Error');
				message.style.display = '';
				message.textContent = String(error);
			}).finally(function() {
				refresh.disabled = false;
			});
		}

		function scheduleAuto() {
			if (autoTimer) { clearTimeout(autoTimer); autoTimer = null; }
			if (!autoCheckbox.checked) return;
			autoTimer = setTimeout(function() {
				if (typeof document !== 'undefined' && logsRoot && logsRoot.isConnected === false) {
					autoTimer = null;
					return;
				}
				if (typeof document !== 'undefined' && document.hidden === true) {
					scheduleAuto();
					return;
				}
				loadLogs().finally(scheduleAuto);
			}, 3000);
		}
		autoCheckbox.addEventListener('change', scheduleAuto);

		refresh.addEventListener('click', function(event) {
			event.preventDefault();
			loadLogs();
		});
		source.addEventListener('change', loadLogs);

		const filterCard = E('section', { 'class': 'shum-card' }, [
			E('div', { 'class': 'shum-card-head' }, [
				E('h4', { 'class': 'shum-card-title' }, tr('Filters')),
				countPill
			]),
			E('div', { 'class': 'shum-log-controls' }, [
				E('div', { 'class': 'shum-log-field' }, [ E('label', {}, tr('Log source')), source ]),
				E('div', { 'class': 'shum-log-field' }, [ E('label', {}, tr('Line limit')), limit ]),
				E('div', { 'class': 'shum-log-field' }, [ E('label', {}, tr('Search logs...')), searchInput ]),
				E('div', { style: 'display:flex;align-items:center;gap:0.6rem;' }, [ refresh, autoLabel ])
			]),
			message
		]);

		const outputCard = E('section', { 'class': 'shum-card' }, [
			E('div', { 'class': 'shum-card-head' }, [
				E('h4', { 'class': 'shum-card-title' }, tr('Log output'))
			]),
			output
		]);

		logsRoot = E('div', { 'class': 'cbi-map shum-logs-wrap' }, [
			styles,
			E('h2', {}, tr('Shum logs')),
			E('div', { 'class': 'shum-logs-stack' }, [ filterCard, outputCard ])
		]);
		return logsRoot;
	}
});
