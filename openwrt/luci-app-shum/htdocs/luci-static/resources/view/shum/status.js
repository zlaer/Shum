'require view';
'require rpc';
'require poll';

const callStatus = rpc.declare({ object: 'luci.shum', method: 'status' });

export default view.extend({
	load: function() {
		return callStatus().catch(function(error) {
			return { error: String(error), running: false, tg_stats: {} };
		});
	},

	render: function(data) {
		const fields = [
			[ 'Service', data.running ? 'Running' : 'Stopped' ],
			[ 'nfqws2', data.nfqws2_running ? ('Running (PID ' + (data.nfqws2_pid || '?') + ')') : 'Stopped' ],
			[ 'tg_proxy', data.tg_proxy_running ? 'Running' : 'Stopped' ],
			[ 'Preset', data.preset || 'unknown' ],
			[ 'IP set mode', data.ipset_mode || 'none' ],
			[ 'Game filter', data.game_filter || 'disabled' ],
			[ 'fw4', data.fw4_active ? 'Active' : 'Inactive' ],
			[ 'Telegram counters', JSON.stringify(data.tg_stats || {}) ]
		];
		if (data.error)
			fields.push([ 'Error', String(data.error) ]);

		const rows = fields.map(function(row) {
			return E('tr', {}, [ E('th', {}, row[0]), E('td', {}, row[1]) ]);
		});
		const root = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Shum status')),
			E('table', { 'class': 'table' }, [ E('tbody', {}, rows) ])
		]);
		poll.add(function() { callStatus().catch(function() {}); }, 5);
		poll.start();
		return root;
	}
});
