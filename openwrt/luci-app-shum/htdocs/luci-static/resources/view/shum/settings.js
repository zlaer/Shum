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

		const extraCss = '.shum-settings-wrap { padding-bottom: 1.45rem; }\n.shum-settings-wrap .cbi-section { border: 1px solid rgba(127,127,127,0.24); border-radius: 8px; padding: 0.95rem 1.05rem; margin: 0 0 1rem; background: rgba(127,127,127,0.05); }\n.shum-settings-wrap .cbi-section > h3, .shum-settings-wrap .cbi-section > legend { font-size: 1rem; font-weight: 600; margin: 0 0 0.65rem; padding: 0; border: 0; }';
		const styles = (i18n && typeof i18n.commonStyles === 'function') ? i18n.commonStyles(extraCss) : E('style', {}, extraCss);

		function tabOpt(sec, tabName, cls, key, title, desc) {
			return (typeof sec.taboption === 'function') ? sec.taboption(tabName, cls, key, title, desc) : sec.option(cls, key, title, desc);
		}

		const map = new form.Map('shum', tr('Shum settings'), tr('Configure zapret2 and the transparent Telegram gateway.'));
		const global = map.section(form.NamedSection, 'global', tr('Global'));
		if (typeof global.tab === 'function') {
			global.tab('general', tr('General'));
			global.tab('clients', tr('Devices & Auto-update'));
		}
		tabOpt(global, 'general', form.Flag, 'enabled', tr('Enable Shum'));
		const logLvl = tabOpt(global, 'general', form.ListValue, 'log_level', tr('Log level'));
		if (logLvl && typeof logLvl.value === 'function') {
			[ 'info', 'debug', 'warn', 'error', 'trace' ].forEach(function(lv) { logLvl.value(lv, lv); });
			logLvl.default = 'info';
		}

		const cfMode = tabOpt(global, 'clients', form.ListValue, 'client_filter_mode', tr('Client filter mode'));
		if (cfMode && typeof cfMode.value === 'function') {
			cfMode.value('all', tr('All LAN devices'));
			cfMode.value('include', tr('Only selected IPs / MACs'));
			cfMode.value('exclude', tr('Exclude selected IPs / MACs'));
			cfMode.default = 'all';
		}
		const cfIps = tabOpt(global, 'clients', form.DynamicList, 'client_ips', tr('Client IPs / CIDRs'));
		if (cfIps && typeof cfIps.depends === 'function') {
			cfIps.depends('client_filter_mode', 'include');
			cfIps.depends('client_filter_mode', 'exclude');
		}
		const cfMacs = tabOpt(global, 'clients', form.DynamicList, 'client_macs', tr('Client MAC addresses'));
		if (cfMacs && typeof cfMacs.depends === 'function') {
			cfMacs.depends('client_filter_mode', 'include');
			cfMacs.depends('client_filter_mode', 'exclude');
		}
		const autoUpdHrs = tabOpt(global, 'clients', form.Value, 'lists_update_interval_hours', tr('Auto-update lists interval (hours)'), tr('0 disables scheduled updates (range 0-168 hours).'));
		if (autoUpdHrs) {
			autoUpdHrs.datatype = 'range(0, 168)';
			autoUpdHrs.default = '0';
		}

		const zapret = map.section(form.NamedSection, 'zapret', 'zapret2');
		if (typeof zapret.tab === 'function') {
			zapret.tab('general', tr('General'));
			zapret.tab('advanced', tr('Advanced'));
		}
		tabOpt(zapret, 'general', form.Flag, 'enabled', tr('Enable zapret2'));
		const preset = tabOpt(zapret, 'general', form.ListValue, 'preset', tr('Preset'));
		if (preset && typeof preset.value === 'function')
			(data.catalog && data.catalog.presets || []).forEach(function(item) {
				preset.value(item.id, item.name || item.id);
			});
		const game = tabOpt(zapret, 'general', form.ListValue, 'game_filter', tr('Game filter'));
		if (game && typeof game.value === 'function')
			[ 'disabled', 'all', 'tcp', 'udp' ].forEach(function(value) { game.value(value, value); });
		const ipset = tabOpt(zapret, 'general', form.ListValue, 'ipset_mode', tr('IP set mode'));
		if (ipset && typeof ipset.value === 'function')
			[ 'none', 'loaded', 'any' ].forEach(function(value) { ipset.value(value, value); });
		const discordFake = tabOpt(zapret, 'advanced', form.ListValue, 'discord_udp_fake', tr('Discord UDP fake'));
		const gameFake = tabOpt(zapret, 'advanced', form.ListValue, 'game_udp_fake', tr('Game UDP fake'));
		(data.catalog && data.catalog.fakes || []).forEach(function(fake) {
			const name = typeof fake === 'string' ? fake : fake.name;
			if (name) {
				if (discordFake && typeof discordFake.value === 'function') discordFake.value(name, name);
				if (gameFake && typeof gameFake.value === 'function') gameFake.value(name, name);
			}
		});
		tabOpt(zapret, 'advanced', form.Value, 'game_filter_tcp_ports', tr('Game TCP ports'));
		tabOpt(zapret, 'advanced', form.Value, 'game_filter_udp_ports', tr('Game UDP ports'));
		const cutoff = tabOpt(zapret, 'advanced', form.Value, 'nfq_packet_cutoff', tr('Bypass cutoff (packets)'), tr('Packets tracked per flow before offloading remaining traffic to fast-path (0 disables cutoff).'));
		if (cutoff) {
			cutoff.datatype = 'range(0, 200)';
			cutoff.default = '20';
		}
		const offloadExempt = tabOpt(zapret, 'advanced', form.Flag, 'flow_offload_exempt', tr('Flow offload exemption'));
		if (offloadExempt) {
			offloadExempt.rmempty = false;
			offloadExempt.default = '1';
		}
		const dbgOpt = tabOpt(zapret, 'advanced', form.Flag, 'debug', tr('Debug logging'));
		if (dbgOpt) {
			dbgOpt.rmempty = false;
			dbgOpt.default = '0';
		}
		tabOpt(zapret, 'advanced', form.Value, 'extra_args', tr('Extra parameters'));

		const blockQuic = tabOpt(zapret, 'general', form.Flag, 'block_google_quic', tr('Block Google QUIC (HTTP/3)'), tr('Drops QUIC to Google/YouTube so browsers fall back to TCP TLS where zapret2 desync works reliably.'));
		if (blockQuic) {
			blockQuic.rmempty = false;
			blockQuic.default = '1';
		}
		const autoHost = tabOpt(zapret, 'general', form.Flag, 'auto_hostlist', tr('Auto-detect blocked sites'), tr('Automatically detects DPI-blocked domains (retransmissions, RST, redirects) and appends them to list-auto.txt.'));
		if (autoHost) {
			autoHost.rmempty = false;
			autoHost.default = '0';
		}
		const autoThresh = tabOpt(zapret, 'general', form.Value, 'auto_hostlist_fail_threshold', tr('Auto-detect failure threshold'), tr('Failed connection attempts within the time window before adding a domain (1-20).'));
		if (autoThresh) {
			autoThresh.datatype = 'range(1, 20)';
			autoThresh.default = '3';
			if (typeof autoThresh.depends === 'function')
				autoThresh.depends('auto_hostlist', '1');
		}
		const autoTime = tabOpt(zapret, 'general', form.Value, 'auto_hostlist_fail_time', tr('Auto-detect time window (seconds)'), tr('Time window in seconds in which failed attempts are counted (5-600).'));
		if (autoTime) {
			autoTime.datatype = 'range(5, 600)';
			autoTime.default = '60';
			if (typeof autoTime.depends === 'function')
				autoTime.depends('auto_hostlist', '1');
		}
		const wdEnabled = tabOpt(zapret, 'general', form.Flag, 'watchdog_enabled', tr('Auto-failover Watchdog'), tr('Periodically probes targets and switches to a working preset if DPI bypass stops working twice in a row.'));
		if (wdEnabled) {
			wdEnabled.rmempty = false;
			wdEnabled.default = '0';
		}
		const wdInterval = tabOpt(zapret, 'general', form.Value, 'watchdog_interval_secs', tr('Watchdog interval (seconds)'));
		if (wdInterval) {
			wdInterval.datatype = 'range(60, 3600)';
			wdInterval.default = '300';
			if (typeof wdInterval.depends === 'function')
				wdInterval.depends('watchdog_enabled', '1');
		}

		const tg = map.section(form.NamedSection, 'tg_proxy', tr('Telegram proxy'));
		if (typeof tg.tab === 'function') {
			tg.tab('general', tr('General'));
			tg.tab('advanced', tr('Advanced'));
			tg.tab('explicit', tr('Explicit & Secrets'));
		}
		tabOpt(tg, 'general', form.Flag, 'transparent_enabled', tr('Transparent LAN interception'));
		tabOpt(tg, 'general', form.Value, 'transparent_listen_v4', tr('IPv4 listen address'));
		tabOpt(tg, 'general', form.Value, 'transparent_listen_v6', tr('IPv6 listen address'));
		tabOpt(tg, 'general', form.DynamicList, 'dc_redirects', tr('Direct WSS DC redirects'), tr('Format: <dc>=<ip>, e.g. 2=149.154.167.220'));
		tabOpt(tg, 'general', form.Value, 'cf_proxy_domain', tr('Custom CF proxy domain (optional)'), tr('Recommended: leave empty for auto-rotation of 20 domains'));
		tabOpt(tg, 'general', form.Value, 'pool_size', tr('WS pool size'), tr('Recommended: 4'));
		tabOpt(tg, 'general', form.Value, 'max_age_secs', tr('Pool max age (seconds)'));
		tabOpt(tg, 'general', form.Flag, 'fallback_cfproxy', tr('Cloudflare WS/H2 fallback'));
		tabOpt(tg, 'general', form.Flag, 'tcp_fallback', tr('Direct TCP fallback'));
		const mediaBoost = tabOpt(tg, 'general', form.ListValue, 'media_boost_mode', tr('Media boost mode'), tr('Auto adjusts transfer limits as router load changes. Existing profiles are preserved on upgrade.'));
		if (mediaBoost && typeof mediaBoost.value === 'function') {
			mediaBoost.value('auto', tr('Auto (adaptive)'));
			mediaBoost.value('economy', tr('Economy (low RAM)'));
			mediaBoost.value('balanced', tr('Balanced'));
			mediaBoost.value('extreme', tr('Extreme (higher memory use)'));
			mediaBoost.default = 'balanced';
			mediaBoost.rmempty = false;
		}
		[
			[ 'auto_reserve_mib', tr('Available memory reserve (MiB)'), 4096 ],
			[ 'auto_max_requests', tr('Concurrent HTTP/2 requests per session'), 20 ]
		].forEach(function(spec) {
			const opt = tabOpt(tg, 'advanced', form.Value, spec[0], spec[1], tr('Auto mode only. Leave blank or enter 0 for automatic limits.'));
			if (opt) {
				opt.placeholder = tr('Automatic');
				opt.datatype = 'range(0,' + spec[2] + ')';
				opt.rmempty = true;
				opt.retain = true;
				if (typeof opt.depends === 'function') opt.depends('media_boost_mode', 'auto');
			}
		});
		tabOpt(tg, 'explicit', form.Flag, 'explicit_enabled', tr('Explicit MTProto proxy'));
		tabOpt(tg, 'explicit', form.Value, 'explicit_listen', tr('Explicit listen address'));
		tabOpt(tg, 'explicit', form.Value, 'secret_hex', tr('MTProto secret'));
		tabOpt(tg, 'explicit', form.Value, 'fake_tls_domain', tr('Fake TLS domain'));

		const recStatus = E('span', { style: 'margin-left:.65rem;font-size:.88em;opacity:.88;' }, '');
		const recBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button' }, tr('Apply Telegram recommendations'));
		recBtn.addEventListener('click', function() {
			recBtn.disabled = true;
			recStatus.textContent = tr('Applying...');
			Promise.resolve().then(function() {
				uci.set('shum', 'tg_proxy', 'pool_size', '4');
				uci.set('shum', 'tg_proxy', 'cf_proxy_domain', '');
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

		function randomHex16() {
			const bytes = new Uint8Array(16);
			if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
				crypto.getRandomValues(bytes);
			} else {
				for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
			}
			let hex = '';
			for (let i = 0; i < 16; i++) hex += bytes[i].toString(16).padStart(2, '0');
			return hex;
		}
		function toAsciiHex(str) {
			let out = '';
			for (let i = 0; i < str.length; i++) out += str.charCodeAt(i).toString(16).padStart(2, '0');
			return out;
		}
		function currentHostAndPort() {
			const host = (typeof window !== 'undefined' && window.location && window.location.hostname) ? window.location.hostname : '192.168.1.1';
			const listen = String(uci.get('shum', 'tg_proxy', 'explicit_listen') || '0.0.0.0:1080');
			const parts = listen.split(':');
			const port = parts[parts.length - 1] || '1080';
			return { host: host, port: port };
		}
		function buildTgUrl() {
			const hp = currentHostAndPort();
			const sec = String(uci.get('shum', 'tg_proxy', 'secret_hex') || '');
			return 'tg://proxy?server=' + encodeURIComponent(hp.host) + '&port=' + encodeURIComponent(hp.port) + '&secret=' + encodeURIComponent(sec);
		}
		const tgLinkInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'readonly': 'readonly', 'value': buildTgUrl(), 'style': 'min-width: 19rem; font-family: monospace; font-size: 0.84rem;' });
		const tgGenStatus = E('span', { style: 'font-size:0.86rem;opacity:0.88;' }, '');
		const genSecBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button' }, tr('Generate ee-secret'));
		const copyLinkBtn = E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'type': 'button' }, tr('Copy tg://proxy'));
		genSecBtn.addEventListener('click', function() {
			const domain = String(uci.get('shum', 'tg_proxy', 'fake_tls_domain') || 'www.cloudflare.com').trim() || 'www.cloudflare.com';
			const sec = 'ee' + randomHex16() + toAsciiHex(domain);
			uci.set('shum', 'tg_proxy', 'secret_hex', sec);
			const secField = document.querySelector && document.querySelector('input[id*="secret_hex"]');
			if (secField) secField.value = sec;
			tgLinkInput.value = buildTgUrl();
			tgGenStatus.style.color = '#16a34a';
			tgGenStatus.textContent = sec.slice(0, 16) + '... (' + tr('Save') + ')';
		});
		copyLinkBtn.addEventListener('click', function() {
			const val = tgLinkInput.value;
			if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
				navigator.clipboard.writeText(val).then(function() {
					tgGenStatus.style.color = '#16a34a';
					tgGenStatus.textContent = tr('Copied!');
				}).catch(function() {});
			}
		});

		const tgLinkCard = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, tr('Telegram Proxy Link')),
			E('p', { style: 'margin:0 0 .65rem;opacity:.85;' }, tr('Generate random ee-secret for Fake-TLS explicit proxy and copy tg://proxy link for Telegram clients.')),
			E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:.55rem;' }, [ tgLinkInput, genSecBtn, copyLinkBtn, tgGenStatus ])
		]);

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
			children.push(tgLinkCard);
			children.push(extraCard);
			return E('div', { 'class': 'shum-settings-wrap' }, children);
		});
	}
});
