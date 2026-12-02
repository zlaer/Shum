'require view';
'require rpc';
'require uci';
'require form';
'require view.shum.i18n as i18n';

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
		const tr = (i18n && typeof i18n.tr === 'function') ? i18n.tr.bind(i18n) : function(s) { return _(s); };

		const styles = E('style', {}, [
			'.shum-settings-wrap { padding-bottom: 1.45rem; }',
			'.shum-settings-wrap .cbi-section { border: 1px solid rgba(127,127,127,0.24); border-radius: 8px; padding: 0.95rem 1.05rem; margin: 0 0 1rem; background: rgba(127,127,127,0.05); }',
			'.shum-settings-wrap .cbi-section > h3, .shum-settings-wrap .cbi-section > legend { font-size: 1rem; font-weight: 600; margin: 0 0 0.65rem; padding: 0; border: 0; }'
		].join('\n'));

		const map = new form.Map('shum', tr('Shum settings'), tr('Configure zapret2 and the transparent Telegram gateway.'));
		const global = map.section(form.NamedSection, 'global', tr('Global'));
		global.option(form.Flag, 'enabled', tr('Enable Shum'));
		global.option(form.Value, 'log_level', tr('Log level'));

		const zapret = map.section(form.NamedSection, 'zapret', 'zapret2');
		zapret.option(form.Flag, 'enabled', tr('Enable zapret2'));
		const preset = zapret.option(form.ListValue, 'preset', tr('Preset'));
		if (preset && typeof preset.value === 'function')
			(data.catalog && data.catalog.presets || []).forEach(function(item) {
				preset.value(item.id, item.name || item.id);
			});
		const game = zapret.option(form.ListValue, 'game_filter', tr('Game filter'));
		if (game && typeof game.value === 'function')
			[ 'disabled', 'all', 'tcp', 'udp' ].forEach(function(value) { game.value(value, value); });
		const ipset = zapret.option(form.ListValue, 'ipset_mode', tr('IP set mode'));
		if (ipset && typeof ipset.value === 'function')
			[ 'none', 'loaded', 'any' ].forEach(function(value) { ipset.value(value, value); });
		const discordFake = zapret.option(form.ListValue, 'discord_udp_fake', tr('Discord UDP fake'));
		const gameFake = zapret.option(form.ListValue, 'game_udp_fake', tr('Game UDP fake'));
		(data.catalog && data.catalog.fakes || []).forEach(function(fake) {
			const name = typeof fake === 'string' ? fake : fake.name;
			if (name) {
				if (discordFake && typeof discordFake.value === 'function') discordFake.value(name, name);
				if (gameFake && typeof gameFake.value === 'function') gameFake.value(name, name);
			}
		});
		zapret.option(form.Value, 'game_filter_tcp_ports', tr('Game TCP ports'));
		zapret.option(form.Value, 'game_filter_udp_ports', tr('Game UDP ports'));
		zapret.option(form.Value, 'extra_args', tr('Extra parameters'));

		const tg = map.section(form.NamedSection, 'tg_proxy', tr('Telegram proxy'));
		tg.option(form.Flag, 'transparent_enabled', tr('Transparent LAN interception'));
		tg.option(form.Value, 'transparent_listen_v4', tr('IPv4 listen address'));
		tg.option(form.Value, 'transparent_listen_v6', tr('IPv6 listen address'));
		tg.option(form.DynamicList, 'dc_redirects', tr('Direct WSS DC redirects'), tr('Format: <dc>=<ip>, e.g. 2=149.154.167.220'));
		tg.option(form.Value, 'cf_proxy_domain', tr('Custom CF proxy domain (optional)'));
		tg.option(form.DynamicList, 'cf_worker_domains', tr('Cloudflare Worker domains'), tr('Optional *.workers.dev hosts for /apiws fallback'));
		tg.option(form.Value, 'pool_size', tr('WS pool size'));
		tg.option(form.Value, 'max_age_secs', tr('Pool max age (seconds)'));
		tg.option(form.Flag, 'fallback_cfproxy', tr('Cloudflare WS/H2 fallback'));
		tg.option(form.Flag, 'tcp_fallback', tr('Direct TCP fallback'));
		tg.option(form.Flag, 'explicit_enabled', tr('Explicit MTProto proxy'));
		tg.option(form.Value, 'explicit_listen', tr('Explicit listen address'));
		tg.option(form.Value, 'secret_hex', tr('MTProto secret'));
		tg.option(form.Value, 'fake_tls_domain', tr('Fake TLS domain'));

		const root = map.render();
		return Promise.resolve(root).then(function(node) {
			const children = [ styles ];
			if (data.error)
				children.push(E('p', { 'class': 'alert-message' }, String(data.error)));
			children.push(node);
			return E('div', { 'class': 'shum-settings-wrap' }, children);
		});
	}
});
