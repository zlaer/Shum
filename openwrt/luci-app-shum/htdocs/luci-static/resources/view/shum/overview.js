'require view';
'require rpc';
'require uci';
'require form';
'require view.shum.i18n as i18n';

const callPresets = rpc.declare({ object: 'luci.shum', method: 'presets' });
const callStatus = rpc.declare({ object: 'luci.shum', method: 'status' });
const callAction = rpc.declare({ object: 'luci.shum', method: 'action', params: [ 'op' ] });
const callCheckUpdate = rpc.declare({ object: 'luci.shum', method: 'check_update' });
const callUpdate = rpc.declare({ object: 'luci.shum', method: 'update', params: [ 'version' ] });
const callUpdateStatus = rpc.declare({ object: 'luci.shum', method: 'update_status' });
const callUninstall = rpc.declare({ object: 'luci.shum', method: 'uninstall' });

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('shum'),
			callPresets(),
			callStatus().catch(function() { return null; })
		]).then(function(values) {
			return { uci: values[0], catalog: values[1], status: values[2] };
		}).catch(function(error) {
			return { uci: {}, catalog: { presets: [] }, status: null, error: String(error) };
		});
	},

	render: function(data) {
		const tr = (i18n && typeof i18n.tr === 'function') ? i18n.tr.bind(i18n) : function(s) { return _(s); };
		const currentLang = (i18n && typeof i18n.getLang === 'function') ? i18n.getLang() : 'ru';

		function formatBytes(n) {
			const v = Number(n) || 0;
			if (v >= 1048576) return (v / 1048576).toFixed(1) + ' MiB';
			if (v >= 1024) return (v / 1024).toFixed(1) + ' KiB';
			return v + ' B';
		}

		function setPill(el, state, text) {
			el.textContent = text;
			el.className = 'shum-pill ' + (state === 'ok' ? 'shum-pill-ok' : (state === 'off' ? 'shum-pill-off' : 'shum-pill-muted'));
		}

		const styles = E('style', {}, [
			'.shum-overview-wrap { padding-bottom: 1.5rem; margin-bottom: 0.75rem; }',
			'.shum-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 0.9rem; margin: 0.75rem 0 1rem; }',
			'.shum-cards-two { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 0.9rem; margin: 1rem 0 1.45rem; }',
			'.shum-card { border: 1px solid rgba(127,127,127,0.24); border-radius: 8px; padding: 0.95rem 1.05rem; background: rgba(127,127,127,0.05); display: flex; flex-direction: column; justify-content: space-between; gap: 0.65rem; }',
			'.shum-card-danger { border-color: rgba(239,68,68,0.34); background: rgba(239,68,68,0.04); }',
			'.shum-card-form { margin-bottom: 0; }',
			'.shum-card-form .cbi-map { margin: 0; padding: 0; }',
			'.shum-lang-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.75rem; padding-bottom: 0.65rem; border-bottom: 1px solid rgba(127,127,127,0.18); }',
			'.shum-lang-label { font-weight: 600; font-size: 0.92rem; }',
			'.shum-card-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; }',
			'.shum-card-title { font-size: 1rem; font-weight: 600; margin: 0; }',
			'.shum-pill { font-size: 0.78rem; font-weight: 600; padding: 0.18rem 0.55rem; border-radius: 999px; white-space: nowrap; }',
			'.shum-pill-ok { background: rgba(34,197,94,0.16); color: #16a34a; border: 1px solid rgba(34,197,94,0.35); }',
			'.shum-pill-off { background: rgba(239,68,68,0.14); color: #dc2626; border: 1px solid rgba(239,68,68,0.32); }',
			'.shum-pill-muted { background: rgba(127,127,127,0.14); color: inherit; opacity: 0.8; border: 1px solid rgba(127,127,127,0.28); }',
			'.shum-card-meta { font-size: 0.88rem; line-height: 1.45; opacity: 0.9; }',
			'.shum-card-line { display: flex; justify-content: space-between; gap: 0.5rem; padding: 0.14rem 0; }',
			'.shum-card-label { opacity: 0.72; }',
			'.shum-card-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; margin-top: 0.2rem; }',
			'.shum-confirm-box { display: none; flex-direction: column; gap: 0.5rem; padding: 0.65rem 0.75rem; border-radius: 6px; border: 1px solid rgba(239,68,68,0.35); background: rgba(239,68,68,0.08); font-size: 0.86rem; }'
		].join('\n'));

		// Card 1: Shum Daemon
		const svcPill = E('span', {}, '');
		const svcFw4 = E('strong', {}, '');
		const svcVer = E('strong', {}, '');
		const serviceMessage = E('span', { 'class': 'shum-service-message', style: 'font-size: 0.84rem; opacity: 0.85;' }, '');

		// Card 2: DPI Bypass (zapret2)
		const dpiPill = E('span', {}, '');
		const dpiPreset = E('strong', {}, '');
		const dpiPid = E('strong', {}, '');
		const dpiMode = E('strong', {}, '');

		// Card 3: Telegram Proxy
		const tgPill = E('span', {}, '');
		const tgSessions = E('strong', {}, '');
		const tgTraffic = E('strong', {}, '');
		const tgTransports = E('strong', {}, '');

		function renderCards(st) {
			if (!st) {
				setPill(svcPill, 'muted', tr('Unavailable'));
				svcFw4.textContent = tr('unknown');
				svcVer.textContent = tr('unknown');
				setPill(dpiPill, 'muted', tr('Unknown'));
				dpiPreset.textContent = '-';
				dpiPid.textContent = '-';
				dpiMode.textContent = '-';
				setPill(tgPill, 'muted', tr('Unknown'));
				tgSessions.textContent = '-';
				tgTraffic.textContent = '-';
				tgTransports.textContent = '-';
				return;
			}
			setPill(svcPill, st.running ? 'ok' : 'off', st.running ? tr('Running') : tr('Stopped'));
			svcFw4.textContent = st.fw4_active ? tr('Active') : tr('Inactive');
			svcVer.textContent = String(st.version || tr('unknown'));

			setPill(dpiPill, st.nfqws2_running ? 'ok' : 'off', st.nfqws2_running ? tr('Active') : tr('Stopped'));
			dpiPreset.textContent = String(st.preset || '-');
			dpiPid.textContent = st.nfqws2_pid ? String(st.nfqws2_pid) : '-';
			const gfText = st.game_filter && st.game_filter !== 'disabled' ? String(st.game_filter) : tr('disabled');
			const ipText = st.ipset_mode && st.ipset_mode !== 'none' ? String(st.ipset_mode) : tr('none');
			dpiMode.textContent = gfText + ' / ' + ipText;

			setPill(tgPill, st.tg_proxy_running ? 'ok' : 'off', st.tg_proxy_running ? tr('Active') : tr('Stopped'));
			const s = st.tg_stats || {};
			tgSessions.textContent = (s.active_connections || 0) + ' ' + tr('active') + ' / ' + (s.intercepted || 0) + ' ' + tr('total');
			tgTraffic.textContent = formatBytes(s.bytes_in) + ' / ' + formatBytes(s.bytes_out);
			tgTransports.textContent = 'ws ' + (s.ws_connections || 0) + ' • cf ' + ((s.cf_ws || 0) + (s.cf_h2 || 0));
		}
		renderCards(data.status);

		const actionBtns = [ 'start', 'stop', 'restart' ].map(function(op) {
			const label = op.charAt(0).toUpperCase() + op.slice(1);
			const btn = E('button', {
				'class': 'btn cbi-button' + (op === 'start' ? ' cbi-button-apply' : (op === 'stop' ? ' cbi-button-reset' : ' cbi-button-action'))
			}, tr(label));
			btn.addEventListener('click', function(event) {
				event.preventDefault();
				actionBtns.forEach(function(b) { b.disabled = true; });
				serviceMessage.textContent = tr('Running ' + op + '...');
				callAction(op).then(function(res) {
					if (res && res.ok === false) {
						serviceMessage.textContent = String(res.error || tr('Action failed'));
						return;
					}
					return callStatus().then(function(st) {
						renderCards(st);
						serviceMessage.textContent = tr('Done');
					}).catch(function() {
						serviceMessage.textContent = tr('Done');
					});
				}).catch(function(err) {
					serviceMessage.textContent = String(err);
				}).finally(function() {
					actionBtns.forEach(function(b) { b.disabled = false; });
				});
			});
			return btn;
		});

		const cardService = E('div', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('Shum Service')),
					svcPill
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
					E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('Firewall (fw4)')), svcFw4 ]),
					E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('Version')), svcVer ])
				])
			]),
			E('div', {}, [
				E('div', { 'class': 'shum-card-actions' }, actionBtns),
				serviceMessage
			])
		]);

		const cardZapret = E('div', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('DPI Bypass')),
					dpiPill
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
					E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('Preset')), dpiPreset ]),
					E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('nfqws2 PID')), dpiPid ]),
					E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('Game / IPSet')), dpiMode ])
				])
			])
		]);

		const cardTg = E('div', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('Telegram Proxy')),
					tgPill
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.55rem;' }, [
					E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('Sessions')), tgSessions ]),
					E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('Traffic (in/out)')), tgTraffic ]),
					E('div', { 'class': 'shum-card-line' }, [ E('span', { 'class': 'shum-card-label' }, tr('Transports')), tgTransports ])
				])
			])
		]);

		const cardsGrid = E('div', { 'class': 'shum-cards' }, [ cardService, cardZapret, cardTg ]);

		// Quick UCI switches & preset selector + UI language switch
		const map = new form.Map('shum', tr('Quick Controls'), tr('Toggle core modules and choose the active zapret2 strategy.'));

		const global = map.section(form.NamedSection, 'global', tr('Service'));
		global.option(form.Flag, 'enabled', tr('Enable Shum'));

		const zapret = map.section(form.NamedSection, 'zapret', 'zapret2');
		zapret.option(form.Flag, 'enabled', tr('Enable zapret2'));
		const preset = zapret.option(form.ListValue, 'preset', tr('Preset'));
		if (preset && typeof preset.value === 'function')
			(data.catalog && data.catalog.presets || []).forEach(function(item) {
				preset.value(item.id, item.name || item.id);
			});

		const tg = map.section(form.NamedSection, 'tg_proxy', tr('Telegram proxy'));
		tg.option(form.Flag, 'transparent_enabled', tr('Transparent LAN proxy'));

		const langSelect = E('select', {
			'class': 'cbi-input-select shum-lang-select',
			'aria-label': tr('Interface language')
		}, [
			E('option', { value: 'ru' }, 'Русский'),
			E('option', { value: 'en' }, 'English')
		]);
		langSelect.value = currentLang;
		langSelect.addEventListener('change', function() {
			if (i18n && typeof i18n.setLang === 'function')
				i18n.setLang(langSelect.value);
			if (typeof window !== 'undefined' && window.location && typeof window.location.reload === 'function')
				window.location.reload();
		});
		const langRow = E('div', { 'class': 'shum-lang-row' }, [
			E('span', { 'class': 'shum-lang-label' }, tr('Interface language')),
			langSelect
		]);

		// Updates card
		const currentVer = (data.status && data.status.version) ? String(data.status.version) : tr('unknown');
		const versionBadge = E('span', { 'class': 'shum-pill shum-pill-muted shum-current-version' }, currentVer);
		const checkMessage = E('div', { 'class': 'shum-card-meta shum-version-message' }, tr('Check GitHub Releases for new Shum and LuCI packages.'));
		const checkBtn = E('button', { 'class': 'btn cbi-button cbi-button-action' }, tr('Check for updates'));
		const updateBtn = E('button', {
			'class': 'btn cbi-button cbi-button-apply',
			style: 'display: none;'
		}, tr('Update now'));

		let targetVersion = '';
		let pollTimer = null;
		let overviewWrap = null;

		function stopPolling() {
			if (pollTimer) {
				clearTimeout(pollTimer);
				pollTimer = null;
			}
		}

		function describeProgress(st) {
			const state = String((st && st.state) || '');
			switch (state) {
			case 'starting':
			case 'metadata':
				return tr('Contacting GitHub Releases...');
			case 'downloading':
				return tr('Downloading ') + String(st.asset || '') + ' (' + formatBytes(st.bytes) + ')';
			case 'installing':
				return tr('Installing packages...');
			case 'restarting':
				return tr('Restarting services...');
			default:
				return tr('Installing update...');
			}
		}

		function finishUpdate(state, st) {
			stopPolling();
			if (state === 'done') {
				if (st && st.current_version)
					versionBadge.textContent = String(st.current_version);
				updateBtn.style.display = 'none';
				checkMessage.textContent = tr('Updated to ') + String((st && st.current_version) || targetVersion) + tr('. Reload the page to see the new version.');
				return;
			}
			updateBtn.disabled = false;
			checkBtn.disabled = false;
			updateBtn.style.display = 'none';
			const reason = (st && (st.error || st.state)) || tr('unknown error');
			const tail = (st && st.log_tail) ? ' (' + String(st.log_tail) + ')' : '';
			checkMessage.textContent = tr('Update failed: ') + String(reason) + tail;
		}

		function pollUpdate(remaining) {
			pollTimer = setTimeout(function() {
				if (typeof document !== 'undefined' && overviewWrap && overviewWrap.isConnected === false) {
					stopPolling();
					return;
				}
				callUpdateStatus().then(function(st) {
					const state = String((st && st.state) || '');
					if (state === 'done' && !(st && st.ok === false)) {
						finishUpdate('done', st);
						return;
					}
					if (state === 'failed' || (st && st.ok === false)) {
						finishUpdate('failed', st);
						return;
					}
					if (state === 'idle' && remaining < 20) {
						finishUpdate('failed', { error: tr('update job disappeared') });
						return;
					}
					checkMessage.textContent = describeProgress(st);
					if (remaining <= 0) {
						finishUpdate('failed', { error: tr('update is taking too long, check the Logs tab') });
						return;
					}
					pollUpdate(remaining - 1);
				}).catch(function(err) {
					if (remaining <= 0)
						finishUpdate('failed', { error: String(err) });
					else
						pollUpdate(remaining - 1);
				});
			}, 900);
		}

		checkBtn.addEventListener('click', function(event) {
			event.preventDefault();
			checkBtn.disabled = true;
			checkMessage.textContent = tr('Checking GitHub Releases...');
			callCheckUpdate().then(function(res) {
				if (!res || res.ok === false) {
					checkMessage.textContent = String((res && res.error) || tr('Version check failed'));
					updateBtn.style.display = 'none';
					return;
				}
				if (res.current_version)
					versionBadge.textContent = String(res.current_version);
				if (res.update_available) {
					targetVersion = String(res.tag || res.latest_version || '');
					checkMessage.textContent = tr('New version available: ') + String(res.latest_version || res.tag);
					updateBtn.style.display = '';
				} else {
					targetVersion = '';
					checkMessage.textContent = tr('Up to date (') + String(res.latest_version || currentVer) + ')';
					updateBtn.style.display = 'none';
				}
			}).catch(function(err) {
				checkMessage.textContent = String(err);
				updateBtn.style.display = 'none';
			}).finally(function() {
				checkBtn.disabled = false;
			});
		});

		updateBtn.addEventListener('click', function(event) {
			event.preventDefault();
			updateBtn.disabled = true;
			checkBtn.disabled = true;
			checkMessage.textContent = tr('Starting update...');
			callUpdate(targetVersion).then(function(res) {
				if (!res) {
					finishUpdate('failed', { error: tr('empty update response') });
					return;
				}
				if (res.ok === false && String(res.state || '') !== 'running') {
					finishUpdate('failed', { error: String(res.error || tr('update failed')) });
					return;
				}
				checkMessage.textContent = describeProgress({ state: String(res.state || 'starting') });
				pollUpdate(600);
			}).catch(function(err) {
				finishUpdate('failed', { error: String(err) });
			});
		});

		const updateCard = E('div', { 'class': 'shum-card' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('Updates')),
					versionBadge
				]),
				E('div', { style: 'margin-top: 0.5rem;' }, [ checkMessage ])
			]),
			E('div', { 'class': 'shum-card-actions' }, [ checkBtn, updateBtn ])
		]);

		// Full uninstall card with explicit two-step confirmation
		const uninstallOpenBtn = E('button', { 'class': 'btn cbi-button cbi-button-reset' }, tr('Uninstall Shum'));
		const uninstallConfirmBtn = E('button', { 'class': 'btn cbi-button cbi-button-negative' }, tr('Confirm uninstall'));
		const uninstallCancelBtn = E('button', { 'class': 'btn cbi-button' }, tr('Cancel'));
		const uninstallMessage = E('span', { 'class': 'shum-uninstall-message', style: 'font-size: 0.84rem; opacity: 0.88;' }, '');
		const uninstallConfirmBox = E('div', { 'class': 'shum-confirm-box' }, [
			E('div', {}, tr('Confirm full removal? This deletes shum, luci-app-shum, firewall rules, custom lists, and /etc/config/shum.')),
			E('div', { 'class': 'shum-card-actions' }, [ uninstallConfirmBtn, uninstallCancelBtn ])
		]);

		uninstallOpenBtn.addEventListener('click', function(event) {
			event.preventDefault();
			uninstallOpenBtn.style.display = 'none';
			uninstallConfirmBox.style.display = 'flex';
			uninstallMessage.textContent = '';
		});

		uninstallCancelBtn.addEventListener('click', function(event) {
			event.preventDefault();
			uninstallConfirmBox.style.display = 'none';
			uninstallOpenBtn.style.display = '';
			uninstallMessage.textContent = '';
		});

		uninstallConfirmBtn.addEventListener('click', function(event) {
			event.preventDefault();
			uninstallConfirmBtn.disabled = true;
			uninstallCancelBtn.disabled = true;
			uninstallMessage.textContent = tr('Starting full uninstall...');
			callUninstall().then(function(res) {
				if (res && res.ok === false) {
					uninstallConfirmBtn.disabled = false;
					uninstallCancelBtn.disabled = false;
					uninstallMessage.textContent = String(res.error || tr('Uninstall failed'));
					return;
				}
				uninstallConfirmBox.style.display = 'none';
				uninstallMessage.textContent = tr('Uninstalling Shum... Removing packages, firewall rules, and configs.');
				setTimeout(function() {
					if (typeof window !== 'undefined' && window.location)
						window.location.href = (typeof L !== 'undefined' && typeof L.url === 'function') ? L.url('admin/status/overview') : '/';
				}, 2500);
			}).catch(function(err) {
				uninstallConfirmBtn.disabled = false;
				uninstallCancelBtn.disabled = false;
				uninstallMessage.textContent = String(err);
			});
		});

		const uninstallCard = E('div', { 'class': 'shum-card shum-card-danger' }, [
			E('div', {}, [
				E('div', { 'class': 'shum-card-head' }, [
					E('h4', { 'class': 'shum-card-title' }, tr('Uninstall Shum'))
				]),
				E('div', { 'class': 'shum-card-meta', style: 'margin-top: 0.5rem;' }, tr('Completely remove shum, luci-app-shum, firewall rules, lists, and /etc/config/shum.'))
			]),
			E('div', {}, [
				E('div', { 'class': 'shum-card-actions' }, [ uninstallOpenBtn ]),
				uninstallConfirmBox,
				uninstallMessage
			])
		]);

		const bottomGrid = E('div', { 'class': 'shum-cards-two' }, [ updateCard, uninstallCard ]);

		const root = map.render();
		return Promise.resolve(root).then(function(node) {
			const children = [ styles, E('h2', {}, tr('Shum overview')) ];
			if (data.error)
				children.push(E('p', { 'class': 'alert-message' }, String(data.error)));
			const quickCard = E('div', { 'class': 'shum-card shum-card-form' }, [ langRow, node ]);
			children.push(cardsGrid, quickCard, bottomGrid);
			overviewWrap = E('div', { 'class': 'cbi-map shum-overview-wrap' }, children);
			return overviewWrap;
		});
	}
});
