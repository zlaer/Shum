'require view';
'require rpc';
'require uci';
'require form';

const callPresets = rpc.declare({ object: 'luci.shum', method: 'presets' });
const callStatus = rpc.declare({ object: 'luci.shum', method: 'status' });
const callCheckUpdate = rpc.declare({ object: 'luci.shum', method: 'check_update' });
const callUpdate = rpc.declare({ object: 'luci.shum', method: 'update', params: [ 'version' ] });
const callUpdateStatus = rpc.declare({ object: 'luci.shum', method: 'update_status' });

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
		const map = new form.Map('shum', _('Shum overview'), _('Quick on/off controls, version check, and preset selection.'));

		const global = map.section(form.NamedSection, 'global', _('Service'));
		global.option(form.Flag, 'enabled', _('Enable Shum'));

		const zapret = map.section(form.NamedSection, 'zapret', _('zapret2'));
		zapret.option(form.Flag, 'enabled', _('Enable zapret2'));
		const preset = zapret.option(form.ListValue, 'preset', _('Preset'));
		if (preset && typeof preset.value === 'function')
			(data.catalog && data.catalog.presets || []).forEach(function(item) {
				preset.value(item.id, item.name || item.id);
			});

		const currentVer = (data.status && data.status.version) ? String(data.status.version) : _('unknown');
		const versionBadge = E('strong', { 'class': 'shum-current-version' }, currentVer);
		const checkMessage = E('span', { 'class': 'shum-version-message', style: 'margin-left: 0.75rem;' }, '');
		const checkBtn = E('button', { 'class': 'btn cbi-button cbi-button-action' }, _('Check for updates'));
		const updateBtn = E('button', {
			'class': 'btn cbi-button cbi-button-apply',
			style: 'display: none; margin-left: 0.5rem;'
		}, _('Update now'));

		let targetVersion = '';
		let pollTimer = null;

		function stopPolling() {
			if (pollTimer) {
				clearTimeout(pollTimer);
				pollTimer = null;
			}
		}

		function formatMiB(bytes) {
			const n = Number(bytes);
			if (!isFinite(n) || n <= 0)
				return '0 MiB';
			return (n / 1048576).toFixed(1) + ' MiB';
		}

		function describeProgress(st) {
			const state = String((st && st.state) || '');
			switch (state) {
			case 'starting':
			case 'metadata':
				return _('Contacting GitHub Releases...');
			case 'downloading':
				return _('Downloading ') + String(st.asset || '') + ' (' + formatMiB(st.bytes) + ')';
			case 'installing':
				return _('Installing packages...');
			case 'restarting':
				return _('Restarting services...');
			default:
				return _('Installing update...');
			}
		}

		function finishUpdate(state, st) {
			stopPolling();
			if (state === 'done') {
				if (st && st.current_version)
					versionBadge.textContent = String(st.current_version);
				updateBtn.style.display = 'none';
				checkMessage.textContent = _('Updated to ') + String((st && st.current_version) || targetVersion) + _('. Reload the page to see the new version.');
				return;
			}
			updateBtn.disabled = false;
			checkBtn.disabled = false;
			updateBtn.style.display = 'none';
			const reason = (st && (st.error || st.state)) || _('unknown error');
			const tail = (st && st.log_tail) ? ' (' + String(st.log_tail) + ')' : '';
			checkMessage.textContent = _('Update failed: ') + String(reason) + tail;
		}

		function pollUpdate(remaining) {
			pollTimer = setTimeout(function() {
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
						finishUpdate('failed', { error: _('update job disappeared') });
						return;
					}
					checkMessage.textContent = describeProgress(st);
					if (remaining <= 0) {
						finishUpdate('failed', { error: _('update is taking too long, check the Logs tab') });
						return;
					}
					pollUpdate(remaining - 1);
				}).catch(function(err) {
					/* The router restarts services mid-upgrade, so a single failed poll
					 * is expected; keep polling until the budget runs out. */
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
			checkMessage.textContent = _('Checking GitHub Releases...');
			callCheckUpdate().then(function(res) {
				if (!res || res.ok === false) {
					checkMessage.textContent = String((res && res.error) || _('Version check failed'));
					updateBtn.style.display = 'none';
					return;
				}
				if (res.current_version)
					versionBadge.textContent = String(res.current_version);
				if (res.update_available) {
					targetVersion = String(res.tag || res.latest_version || '');
					checkMessage.textContent = _('New version available: ') + String(res.latest_version || res.tag);
					updateBtn.style.display = '';
				} else {
					targetVersion = '';
					checkMessage.textContent = _('Up to date (') + String(res.latest_version || currentVer) + ')';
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
			checkMessage.textContent = _('Starting update...');
			callUpdate(targetVersion).then(function(res) {
				if (!res) {
					finishUpdate('failed', { error: _('empty update response') });
					return;
				}
				if (res.ok === false && String(res.state || '') !== 'running') {
					finishUpdate('failed', { error: String(res.error || _('update failed')) });
					return;
				}
				checkMessage.textContent = describeProgress({ state: String(res.state || 'starting') });
				pollUpdate(600);
			}).catch(function(err) {
				finishUpdate('failed', { error: String(err) });
			});
		});

		const versionBox = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Version & Updates')),
			E('div', { 'class': 'cbi-section-node', style: 'padding: 0.75rem 1rem;' }, [
				E('div', { style: 'margin-bottom: 0.5rem;' }, [
					E('span', {}, _('Current version: ')),
					versionBadge
				]),
				E('div', {}, [ checkBtn, updateBtn, checkMessage ])
			])
		]);

		const root = map.render();
		return Promise.resolve(root).then(function(node) {
			const children = [];
			if (data.error)
				children.push(E('p', { 'class': 'alert-message' }, String(data.error)));
			children.push(versionBox, node);
			return E('div', {}, children);
		});
	}
});
