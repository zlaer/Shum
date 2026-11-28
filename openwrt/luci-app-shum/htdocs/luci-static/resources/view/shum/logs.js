'require view';
'require rpc';

const getLogs = rpc.declare({ object: 'luci.shum', method: 'logs' });
const sources = [ 'all', 'shumd', 'nfqws2', 'tg', 'logread' ];

export default view.extend({
	load: function() {
		return getLogs({ source: 'all', limit: 100 }).then(function(data) { return data || { lines: [] }; })
			.catch(function(error) { return { lines: [], error: String(error) }; });
	},

	render: function(data) {
		const source = E('select', { 'aria-label': _('Log source') }, sources.map(function(value) {
			return E('option', { value: value }, value);
		}));
		const limit = E('input', { type: 'number', min: '0', max: '10000', value: '100', 'aria-label': _('Line limit') });
		const output = E('pre', { 'class': 'shum-log-output' }, (data.lines || []).map(function(line) { return E('div', {}, String(line)); }));
		const message = E('p', { 'class': 'alert-message' }, data.error ? String(data.error) : '');
		const refresh = E('button', { 'class': 'btn' }, _('Refresh'));
		refresh.addEventListener('click', function(event) {
			event.preventDefault();
			const count = Math.max(0, Math.min(10000, Number(limit.value) || 0));
			getLogs({ source: source.value || 'all', limit: count }).then(function(result) {
				output.replaceChildren(...(result.lines || []).map(function(line) { return E('div', {}, String(line)); }));
				message.textContent = '';
			}).catch(function(error) { message.textContent = String(error); });
		});
		return E('div', { 'class': 'cbi-map' }, [ E('h2', {}, _('Shum logs')), source, limit, refresh, message, output ]);
	}
});
