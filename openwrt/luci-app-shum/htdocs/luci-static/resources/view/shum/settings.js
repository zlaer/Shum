'require view';
'require rpc';
'require uci';
'require form';
'require view.shum.i18n as i18n';

const callPresets = rpc.declare({ object: 'luci.shum', method: 'presets' });
const callExportBackup = rpc.declare({ object: 'luci.shum', method: 'export_backup' });
const callImportBackup = rpc.declare({ object: 'luci.shum', method: 'import_backup', params: [ 'data' ] });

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

		const blockQuic = zapret.option(form.Flag, 'block_google_quic', tr('Block Google QUIC (HTTP/3)'), tr('Drops QUIC to Google/YouTube so browsers fall back to TCP TLS where zapret2 desync works reliably.'));
		if (blockQuic) {
			blockQuic.rmempty = false;
			blockQuic.default = '1';
		}
		const autoHost = zapret.option(form.Flag, 'auto_hostlist', tr('Auto-detect blocked sites'), tr('Automatically detects DPI-blocked domains (retransmissions, RST, redirects) and appends them to list-auto.txt.'));
		if (autoHost) {
			autoHost.rmempty = false;
			autoHost.default = '0';
		}
		const autoThresh = zapret.option(form.Value, 'auto_hostlist_fail_threshold', tr('Auto-detect failure threshold'), tr('Failed connection attempts within the time window before adding a domain (1-20).'));
		if (autoThresh) {
			autoThresh.datatype = 'range(1, 20)';
			autoThresh.default = '3';
			if (typeof autoThresh.depends === 'function')
				autoThresh.depends('auto_hostlist', '1');
		}
		const autoTime = zapret.option(form.Value, 'auto_hostlist_fail_time', tr('Auto-detect time window (seconds)'), tr('Time window in seconds in which failed attempts are counted (5-600).'));
		if (autoTime) {
			autoTime.datatype = 'range(5, 600)';
			autoTime.default = '60';
			if (typeof autoTime.depends === 'function')
				autoTime.depends('auto_hostlist', '1');
		}
		const wdEnabled = zapret.option(form.Flag, 'watchdog_enabled', tr('Auto-failover Watchdog'), tr('Periodically probes targets and switches to a working preset if DPI bypass stops working twice in a row.'));
		if (wdEnabled) {
			wdEnabled.rmempty = false;
			wdEnabled.default = '0';
		}
		const wdInterval = zapret.option(form.Value, 'watchdog_interval_secs', tr('Watchdog interval (seconds)'));
		if (wdInterval) {
			wdInterval.datatype = 'range(60, 3600)';
			wdInterval.default = '300';
			if (typeof wdInterval.depends === 'function')
				wdInterval.depends('watchdog_enabled', '1');
		}

		const tg = map.section(form.NamedSection, 'tg_proxy', tr('Telegram proxy'));
		tg.option(form.Flag, 'transparent_enabled', tr('Transparent LAN interception'));
		tg.option(form.Value, 'transparent_listen_v4', tr('IPv4 listen address'));
		tg.option(form.Value, 'transparent_listen_v6', tr('IPv6 listen address'));
		tg.option(form.DynamicList, 'dc_redirects', tr('Direct WSS DC redirects'), tr('Format: <dc>=<ip>, e.g. 2=149.154.167.220'));
		tg.option(form.Value, 'cf_proxy_domain', tr('Custom CF proxy domain (optional)'), tr('Recommended: leave empty for auto-rotation of 20 domains'));
		tg.option(form.DynamicList, 'cf_worker_domains', tr('Cloudflare Worker domains'), tr('Optional *.workers.dev hosts for /apiws fallback'));
		tg.option(form.Value, 'pool_size', tr('WS pool size'), tr('Recommended: 4'));
		tg.option(form.Value, 'max_age_secs', tr('Pool max age (seconds)'));
		tg.option(form.Flag, 'fallback_cfproxy', tr('Cloudflare WS/H2 fallback'));
		tg.option(form.Flag, 'tcp_fallback', tr('Direct TCP fallback'));
		const mediaBoost = tg.option(form.ListValue, 'media_boost_mode', tr('Media boost mode'), tr('Controls parallel HTTP/2 media lanes, pipelining depth, and socket buffers for Telegram downloads.'));
		if (mediaBoost && typeof mediaBoost.value === 'function') {
			mediaBoost.value('economy', tr('Economy (low RAM)'));
			mediaBoost.value('balanced', tr('Balanced (recommended)'));
			mediaBoost.value('extreme', tr('Extreme (max speed)'));
			mediaBoost.default = 'balanced';
			mediaBoost.rmempty = false;
		}
		tg.option(form.Flag, 'explicit_enabled', tr('Explicit MTProto proxy'));
		tg.option(form.Value, 'explicit_listen', tr('Explicit listen address'));
		tg.option(form.Value, 'secret_hex', tr('MTProto secret'));
		tg.option(form.Value, 'fake_tls_domain', tr('Fake TLS domain'));

		const recStatus = E('span', { style: 'margin-left:.65rem;font-size:.88em;opacity:.88;' }, '');
		const recBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button' }, tr('Apply Telegram recommendations'));
		recBtn.addEventListener('click', function() {
			recBtn.disabled = true;
			recStatus.textContent = tr('Applying...');
			Promise.resolve().then(function() {
				uci.set('shum', 'tg_proxy', 'pool_size', '4');
				uci.set('shum', 'tg_proxy', 'cf_proxy_domain', '');
				uci.set('shum', 'tg_proxy', 'media_boost_mode', 'balanced');
				return uci.save();
			}).then(function() {
				return uci.apply();
			}).then(function() {
				recStatus.style.color = '#16a34a';
				recStatus.textContent = tr('Telegram recommendations applied (pool_size=4, auto-rotation)');
				setTimeout(function() { location.reload(); }, 900);
			}).catch(function(err) {
				recStatus.style.color = '#dc2626';
				recStatus.textContent = String(err);
			}).finally(function() {
				recBtn.disabled = false;
			});
		});

		const backupStatus = E('span', { style: 'margin-left:.65rem;font-size:.88em;opacity:.88;' }, '');
		const exportBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button' }, tr('Export backup (JSON)'));
		exportBtn.addEventListener('click', function() {
			exportBtn.disabled = true;
			backupStatus.textContent = tr('Loading...');
			callExportBackup().then(function(res) {
				if (!res || !res.ok || !res.bundle) {
					backupStatus.style.color = '#dc2626';
					backupStatus.textContent = (res && res.error) ? String(res.error) : tr('Error');
					return;
				}
				const jsonText = JSON.stringify(res.bundle, null, 2);
				const blob = new Blob([ jsonText ], { type: 'application/json' });
				const url = URL.createObjectURL(blob);
				const link = document.createElement('a');
				link.href = url;
				link.download = 'shum-backup-' + String(res.bundle.shum_version || 'shum') + '.json';
				document.body.appendChild(link);
				link.click();
				document.body.removeChild(link);
				URL.revokeObjectURL(url);
				backupStatus.style.color = '#16a34a';
				backupStatus.textContent = tr('Done');
			}).catch(function(err) {
				backupStatus.style.color = '#dc2626';
				backupStatus.textContent = String(err);
			}).finally(function() {
				exportBtn.disabled = false;
			});
		});

		const fileInput = E('input', { 'type': 'file', 'accept': '.json,application/json', style: 'max-width: 16rem;' });
		const importBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply', 'type': 'button' }, tr('Import backup'));
		importBtn.addEventListener('click', function() {
			const file = fileInput.files && fileInput.files[0];
			if (!file) {
				backupStatus.style.color = '#dc2626';
				backupStatus.textContent = tr('Select a .json backup file first.');
				return;
			}
			importBtn.disabled = true;
			backupStatus.style.color = '';
			backupStatus.textContent = tr('Saving...');
			file.text().then(function(text) {
				return callImportBackup(text);
			}).then(function(res) {
				if (!res || res.ok === false) {
					backupStatus.style.color = '#dc2626';
					backupStatus.textContent = (res && res.error) ? String(res.error) : tr('Error');
					return;
				}
				backupStatus.style.color = '#16a34a';
				backupStatus.textContent = tr('Backup restored, reloading...');
				setTimeout(function() { location.reload(); }, 1000);
			}).catch(function(err) {
				backupStatus.style.color = '#dc2626';
				backupStatus.textContent = String(err);
			}).finally(function() {
				importBtn.disabled = false;
			});
		});

		const extraCard = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, tr('Backup & Restore')),
			E('p', { style: 'margin:0 0 .65rem;opacity:.85;' }, tr('Export or restore /etc/config/shum and all custom lists as one JSON file.')),
			E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:.55rem;margin-bottom:.75rem;' }, [ recBtn, recStatus ]),
			E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:.55rem;' }, [ exportBtn, fileInput, importBtn, backupStatus ])
		]);

		const root = map.render();
		return Promise.resolve(root).then(function(node) {
			const children = [ styles ];
			if (data.error)
				children.push(E('p', { 'class': 'alert-message' }, String(data.error)));
			children.push(node);
			children.push(extraCard);
			return E('div', { 'class': 'shum-settings-wrap' }, children);
		});
	}
});
