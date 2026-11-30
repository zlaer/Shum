'require view';
'require rpc';
'require uci';
'require form';

const callPresets = rpc.declare({ object: 'luci.shum', method: 'presets' });

return view.extend({
	load: function() {
		return Promise.all([ uci.load('shum'), callPresets() ]).then(function(values) {
			return { uci: values[0], catalog: values[1] };
		}).catch(function(error) {
			return { uci: {}, catalog: { presets: [], fakes: [] }, error: String(error) };
		});
	},

	render: function(data) {
		const map = new form.Map('shum', _('Shum settings'), _('Configure zapret2 and the transparent Telegram gateway.'));
		const global = map.section(form.NamedSection, 'global', _('Global'));
		global.option(form.Flag, 'enabled', _('Enable Shum'));
		global.option(form.Value, 'log_level', _('Log level'));

		const zapret = map.section(form.NamedSection, 'zapret', _('zapret2'));
		zapret.option(form.Flag, 'enabled', _('Enable zapret2'));
		const preset = zapret.option(form.ListValue, 'preset', _('Preset'));
		if (preset && typeof preset.value === 'function')
			(data.catalog && data.catalog.presets || []).forEach(function(item) {
				preset.value(item.id, item.name || item.id);
			});
		const game = zapret.option(form.ListValue, 'game_filter', _('Game filter'));
		if (game && typeof game.value === 'function')
			[ 'disabled', 'all', 'tcp', 'udp' ].forEach(function(value) { game.value(value, value); });
		const ipset = zapret.option(form.ListValue, 'ipset_mode', _('IP set mode'));
		if (ipset && typeof ipset.value === 'function')
			[ 'none', 'loaded', 'any' ].forEach(function(value) { ipset.value(value, value); });
	const discordFake = zapret.option(form.ListValue, 'discord_udp_fake', _('Discord UDP fake'));
	const gameFake = zapret.option(form.ListValue, 'game_udp_fake', _('Game UDP fake'));
	(data.catalog && data.catalog.fakes || []).forEach(function(fake) {
		const name = typeof fake === 'string' ? fake : fake.name;
		if (name) {
			if (discordFake && typeof discordFake.value === 'function') discordFake.value(name, name);
			if (gameFake && typeof gameFake.value === 'function') gameFake.value(name, name);
		}
	});
		zapret.option(form.Value, 'game_filter_tcp_ports', _('Game TCP ports'));
		zapret.option(form.Value, 'game_filter_udp_ports', _('Game UDP ports'));
		zapret.option(form.Value, 'extra_args', _('Extra parameters'));

		const tg = map.section(form.NamedSection, 'tg_proxy', _('Telegram proxy'));
		tg.option(form.Flag, 'transparent_enabled', _('Transparent LAN interception'));
		tg.option(form.Value, 'transparent_listen_v4', _('IPv4 listen address'));
		tg.option(form.Value, 'transparent_listen_v6', _('IPv6 listen address'));
		tg.option(form.DynamicList, 'dc_redirects', _('Direct WSS DC redirects'), _('Format: <dc>=<ip>, e.g. 2=149.154.167.220'));
		tg.option(form.DynamicList, 'cf_worker_domains', _('Cloudflare Worker domains (optional)'), _('Optional fallback Worker host or host=ip[:port]'));
		tg.option(form.Value, 'cf_proxy_domain', _('Custom CF proxy domain (optional)'));
		tg.option(form.Flag, 'fallback_cfproxy', _('Cloudflare WS/H2 fallback'));
		tg.option(form.Flag, 'tcp_fallback', _('Direct TCP fallback'));
		tg.option(form.Flag, 'explicit_enabled', _('Explicit MTProto proxy'));
		tg.option(form.Value, 'explicit_listen', _('Explicit listen address'));
		tg.option(form.Value, 'secret_hex', _('MTProto secret'));
		tg.option(form.Value, 'fake_tls_domain', _('Fake TLS domain'));

		const root = map.render();
		if (data.error)
			return Promise.resolve(root).then(function(node) { return E('div', {}, [ E('p', { 'class': 'alert-message' }, String(data.error)), node ]); });
		return root;
	}
});
