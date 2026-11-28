'require view';
'require rpc';

const listNames = [ 'list-general-user', 'list-exclude-user', 'ipset-exclude-user', 'tg-cidrs' ];
const getList = rpc.declare({ object: 'luci.shum', method: 'get_list', params: [ 'name' ] });
const saveList = rpc.declare({ object: 'luci.shum', method: 'save_list', params: [ 'name', 'content' ] });

export default view.extend({
	load: function() {
		return Promise.all(listNames.map(function(name) {
			return getList(name).then(function(value) { return value || { name: name, content: '' }; })
				.catch(function(error) { return { name: name, content: '', error: String(error) }; });
		}));
	},

	render: function(lists) {
		const root = E('div', { 'class': 'cbi-map' }, [ E('h2', {}, _('Domain and IP lists')) ]);
		(lists || []).forEach(function(item) {
			const editor = E('textarea', { 'class': 'cbi-input-textarea', rows: '8', 'aria-label': item.name }, String(item.content || ''));
			const message = E('span', { 'class': 'shum-list-message' }, item.error ? String(item.error) : '');
			const save = E('button', { 'class': 'btn cbi-button cbi-button-save' }, _('Save'));
			save.addEventListener('click', function(event) {
				event.preventDefault();
				save.disabled = true;
				saveList(item.name, editor.value).then(function(result) {
					message.textContent = result && result.ok === false ? String(result.error || 'Save failed') : _('Saved');
				}).catch(function(error) {
					message.textContent = String(error);
				}).finally(function() { save.disabled = false; });
			});
			root.appendChild(E('section', {}, [ E('h3', {}, item.name), editor, save, message ]));
		});
		return root;
	}
});
