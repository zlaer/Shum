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

		const styles = E('style', {}, [
			'.shum-logs-wrap { padding-bottom: 1.5rem; margin-bottom: 0.75rem; }',
			'.shum-logs-stack { display: flex; flex-direction: column; gap: 0.9rem; margin: 0.75rem 0 1.45rem; }',
			'.shum-card { border: 1px solid rgba(127,127,127,0.24); border-radius: 8px; padding: 0.95rem 1.05rem; background: rgba(127,127,127,0.05); display: flex; flex-direction: column; gap: 0.65rem; }',
			'.shum-card-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; }',
			'.shum-card-title { font-size: 1rem; font-weight: 600; margin: 0; }',
			'.shum-pill { font-size: 0.78rem; font-weight: 600; padding: 0.18rem 0.55rem; border-radius: 999px; white-space: nowrap; }',
			'.shum-pill-muted { background: rgba(127,127,127,0.14); color: inherit; opacity: 0.8; border: 1px solid rgba(127,127,127,0.28); }',
			'.shum-log-controls { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 0.75rem; }',
			'.shum-log-field { display: flex; flex-direction: column; gap: 0.25rem; }',
			'.shum-log-field label { font-size: 0.82rem; opacity: 0.78; font-weight: 600; }',
			'.shum-log-output { max-height: 62vh; overflow: auto; margin: 0; padding: 0.75rem 0.85rem; border-radius: 6px; border: 1px solid rgba(127,127,127,0.2); background: rgba(127,127,127,0.06); font-family: monospace; font-size: 0.83rem; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }'
		].join('\n'));

		const source = E('select', { 'class': 'cbi-input-select', 'aria-label': tr('Log source') }, sources.map(function(value) {
			return E('option', { value: value }, value);
		}));
		const limit = E('input', { 'class': 'cbi-input-text', type: 'number', min: '0', max: '10000', value: '100', style: 'width: 7.5rem;', 'aria-label': tr('Line limit') });
		const refresh = E('button', { 'class': 'btn cbi-button cbi-button-action' }, tr('Refresh'));
		const countPill = E('span', { 'class': 'shum-pill shum-pill-muted' }, '');
		const message = E('div', { 'class': 'alert-message', style: (data && data.error) ? '' : 'display: none;' }, (data && data.error) ? String(data.error) : '');
		const output = E('pre', { 'class': 'shum-log-output' }, []);

		function renderLines(arr) {
			const list = Array.isArray(arr) ? arr : [];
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
		renderLines(lines);

		function loadLogs() {
			const count = Math.max(0, Math.min(10000, Number(limit.value) || 0));
			refresh.disabled = true;
			countPill.textContent = tr('Loading...');
			getLogs({ source: source.value || 'all', limit: count }).then(function(result) {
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
				E('div', {}, [ refresh ])
			]),
			message
		]);

		const outputCard = E('section', { 'class': 'shum-card' }, [
			E('div', { 'class': 'shum-card-head' }, [
				E('h4', { 'class': 'shum-card-title' }, tr('Log output'))
			]),
			output
		]);

		return E('div', { 'class': 'cbi-map shum-logs-wrap' }, [
			styles,
			E('h2', {}, tr('Shum logs')),
			E('div', { 'class': 'shum-logs-stack' }, [ filterCard, outputCard ])
		]);
	}
});
