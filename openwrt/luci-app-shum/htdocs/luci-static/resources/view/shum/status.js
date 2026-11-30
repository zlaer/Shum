'require view';
'require rpc';
'require poll';

const callStatus = rpc.declare({ object: 'luci.shum', method: 'status' });

return view.extend({
	load: function() {
		return callStatus().catch(function(error) {
			return { error: String(error), running: false, tg_stats: {} };
		});
	},

	render: function(data) {
		const root = E('div', { 'class': 'cbi-map' });
		const update = function(value) {
			const fields = [
				[ 'Version', value.version || 'unknown' ],
				[ 'Service', value.running ? 'Running' : 'Stopped' ],
				[ 'nfqws2', value.nfqws2_running ? ('Running (PID ' + (value.nfqws2_pid || '?') + ')') : 'Stopped' ],
				[ 'tg_proxy', value.tg_proxy_running ? 'Running' : 'Stopped' ],
				[ 'Preset', value.preset || 'unknown' ],
				[ 'IP set mode', value.ipset_mode || 'none' ],
				[ 'Game filter', value.game_filter || 'disabled' ],
				[ 'fw4', value.fw4_active ? 'Active' : 'Inactive' ],
				[ 'Telegram counters', JSON.stringify(value.tg_stats || {}) ]
			];
			if (value.error)
				fields.push([ 'Error', String(value.error) ]);
			const rows = fields.map(function(row) {
				return E('tr', {}, [ E('th', {}, row[0]), E('td', {}, row[1]) ]);
			});
			root.replaceChildren(E('h2', {}, _('Shum status')), E('table', { 'class': 'table' }, [ E('tbody', {}, rows) ]));
		};
		update(data || {});
		poll.add(function() {
			return callStatus().then(update).catch(function(error) { update({ error: String(error), tg_stats: {} }); });
		}, 5);
		poll.start();
		return root;
	}
});
