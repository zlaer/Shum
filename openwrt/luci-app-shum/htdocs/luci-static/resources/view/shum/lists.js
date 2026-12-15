'require view';
'require rpc';
'require view.shum.i18n as i18n';

const listNames = [ 'list-general-user', 'list-auto', 'list-exclude-user', 'ipset-exclude-user', 'tg-cidrs' ];
const getList = rpc.declare({ object: 'luci.shum', method: 'get_list', params: [ 'name' ] });
const getLists = rpc.declare({ object: 'luci.shum', method: 'get_lists', expect: {} });
const saveList = rpc.declare({ object: 'luci.shum', method: 'save_list', params: [ 'name', 'content' ] });
const callUpdateLists = rpc.declare({ object: 'luci.shum', method: 'update_lists', expect: {} });

const listMeta = {
	'list-general-user': {
		role: 'DPI Bypass • Include Domains',
		desc: 'Extra domains routed through zapret2 DPI bypass in addition to the built-in list-general. One domain per line.'
	},
	'list-auto': {
		role: 'DPI Bypass • Auto-Detected Domains',
		desc: 'Domains automatically discovered by nfqws2 on DPI failure (also active when auto-detect is off). Editable; Clear empties the list.'
	},
	'list-exclude-user': {
		role: 'DPI Bypass • Exclude Domains',
		desc: 'Domains bypassed by zapret2 without packet modification. One domain per line.'
	},
	'ipset-exclude-user': {
		role: 'DPI Bypass • Exclude IPs',
		desc: 'IP addresses and CIDR subnets excluded from zapret2 DPI bypass (local or trusted ranges). One IP or CIDR per line.'
	},
	'tg-cidrs': {
		role: 'Telegram Proxy • Target CIDRs',
		desc: 'Telegram server IP/CIDR ranges intercepted by fw4 into Telegram Proxy in transparent LAN mode. One IP or CIDR per line.'
	}
};

function countEntries(text) {
	if (!text) return 0;
	let count = 0;
	const lines = String(text).split(/\r?\n/);
	for (let i = 0; i < lines.length; i++) {
		const line = lines[i].trim();
		if (line && line.charAt(0) !== '#')
			count++;
	}
	return count;
}

return view.extend({
	load: function() {
		return getLists().then(function(res) {
			if (res && Array.isArray(res.lists) && res.lists.length > 0)
				return res.lists;
			return null;
		}).catch(function() {
			return null;
		}).then(function(batch) {
			if (batch)
				return batch;
			return Promise.all(listNames.map(function(name) {
				return getList(name).then(function(value) { return value || { name: name, content: '' }; })
					.catch(function(error) { return { name: name, content: '', error: String(error) }; });
			}));
		});
	},

	render: function(lists) {
		const tr = (i18n && typeof i18n.tr === 'function') ? i18n.tr.bind(i18n) : function(s) { return _(s); };

		const styles = E('style', {}, [
			'.shum-list-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 0.9rem; margin: 0.75rem 0 1.45rem; }',
			'.shum-card { border: 1px solid rgba(127,127,127,0.24); border-radius: 8px; padding: 0.95rem 1.05rem; background: rgba(127,127,127,0.05); display: flex; flex-direction: column; justify-content: space-between; gap: 0.65rem; }',
			'.shum-card-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; }',
			'.shum-card-title { font-size: 1rem; font-weight: 600; margin: 0; font-family: monospace; }',
			'.shum-card-role { font-size: 0.78rem; font-weight: 600; opacity: 0.72; margin-top: 0.2rem; }',
			'.shum-card-desc { font-size: 0.85rem; line-height: 1.4; opacity: 0.85; margin: 0.35rem 0 0; }',
			'.shum-pill { font-size: 0.78rem; font-weight: 600; padding: 0.18rem 0.55rem; border-radius: 999px; white-space: nowrap; }',
			'.shum-pill-ok { background: rgba(34,197,94,0.16); color: #16a34a; border: 1px solid rgba(34,197,94,0.35); }',
			'.shum-pill-off { background: rgba(239,68,68,0.14); color: #dc2626; border: 1px solid rgba(239,68,68,0.32); }',
			'.shum-pill-muted { background: rgba(127,127,127,0.14); color: inherit; opacity: 0.8; border: 1px solid rgba(127,127,127,0.28); }',
			'.shum-list-editor { width: 100%; box-sizing: border-box; font-family: monospace; font-size: 0.86rem; resize: vertical; }',
			'.shum-card-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.55rem; }',
			'.shum-list-message { font-size: 0.84rem; opacity: 0.88; }'
		].join('\n'));

		const cards = (lists || []).map(function(item, idx) {
			const name = String((item && item.name) || listNames[idx] || 'list');
			const meta = listMeta[name] || { role: 'Custom List', desc: 'One entry per line.' };
			const content = String((item && item.content) || '');
			const hasErr = Boolean(item && item.error);

			const pill = E('span', {
				'class': 'shum-pill ' + (hasErr ? 'shum-pill-off' : 'shum-pill-muted')
			}, hasErr ? tr('Error') : (countEntries(content) + ' ' + tr('entries')));

			const editor = E('textarea', {
				'class': 'cbi-input-textarea shum-list-editor',
				rows: '9',
				'aria-label': name,
				spellcheck: 'false'
			}, content);

			const message = E('span', { 'class': 'shum-list-message' }, hasErr ? String(item.error) : '');
			const save = E('button', { 'class': 'btn cbi-button cbi-button-save' }, tr('Save'));
			const isAuto = name === 'list-auto';
			const clearBtn = isAuto
				? E('button', { 'class': 'btn cbi-button cbi-button-reset', 'type': 'button' }, tr('Clear'))
				: null;

			function persistContent(nextValue) {
				save.disabled = true;
				if (clearBtn) clearBtn.disabled = true;
				message.textContent = tr('Saving...');
				saveList(name, nextValue).then(function(result) {
					if (result && result.ok === false) {
						message.textContent = String(result.error || tr('Save failed'));
						return;
					}
					editor.value = nextValue;
					pill.className = 'shum-pill shum-pill-ok';
					pill.textContent = countEntries(nextValue) + ' ' + tr('entries');
					message.textContent = (result && result.reloaded === false)
						? tr('Saved (reload pending)')
						: tr('Saved');
				}).catch(function(error) {
					message.textContent = String(error);
				}).finally(function() {
					save.disabled = false;
					if (clearBtn) clearBtn.disabled = false;
				});
			}

			save.addEventListener('click', function(event) {
				event.preventDefault();
				persistContent(editor.value);
			});
			if (clearBtn) {
				clearBtn.addEventListener('click', function(event) {
					event.preventDefault();
					persistContent('');
				});
			}

			const actionBtns = clearBtn ? [ save, clearBtn, message ] : [ save, message ];

			return E('section', { 'class': 'shum-card' }, [
				E('div', {}, [
					E('div', { 'class': 'shum-card-head' }, [
						E('h4', { 'class': 'shum-card-title' }, name),
						pill
					]),
					E('div', { 'class': 'shum-card-role' }, tr(meta.role)),
					E('p', { 'class': 'shum-card-desc' }, tr(meta.desc))
				]),
				editor,
				E('div', { 'class': 'shum-card-actions' }, actionBtns)
			]);
		});

		const updateStatus = E('span', { 'style': 'margin-left:.65rem;color:#64748b;font-size:.9em;' }, '');
		const updateBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button' }, tr('Update lists & tg-cidrs'));
		updateBtn.addEventListener('click', function() {
			updateBtn.disabled = true;
			updateStatus.style.color = '#64748b';
			updateStatus.textContent = tr('Updating lists from upstream...');
			callUpdateLists().then(function(res) {
				if (!res || res.ok === false) {
					updateStatus.style.color = '#dc2626';
					updateStatus.textContent = tr('Update failed: ') + ((res && res.error) ? res.error : tr('unknown error'));
					return;
				}
				updateStatus.style.color = '#16a34a';
				updateStatus.textContent = tr('Lists updated: ') + String(res.updated || 0);
				setTimeout(function() { location.reload(); }, 900);
			}).catch(function(err) {
				updateStatus.style.color = '#dc2626';
				updateStatus.textContent = String(err);
			}).finally(function() {
				updateBtn.disabled = false;
			});
		});

		return E('div', { 'class': 'cbi-map', style: 'padding-bottom: 1rem;' }, [
			styles,
			E('h2', {}, tr('Domain and IP lists')),
			E('div', { 'class': 'cbi-map-descr' }, tr('Edit custom domain hostlists and IP/CIDR sets. Saving validates entries and reloads Shum automatically.')),
			E('div', { 'style': 'display:flex;align-items:center;flex-wrap:wrap;gap:.5rem;margin:.75rem 0 1rem;' }, [ updateBtn, updateStatus ]),
			E('div', { 'class': 'shum-list-cards' }, cards)
		]);
	}
});
