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
			return { uci: {}, catalog: { presets: [] }, error: String(error) };
		});
	},

	render: function(data) {
		const map = new form.Map('shum', _('Shum overview'), _('Quick on/off controls and preset selection.'));

		const global = map.section(form.NamedSection, 'global', _('Service'));
		global.option(form.Flag, 'enabled', _('Enable Shum'));

		const zapret = map.section(form.NamedSection, 'zapret', _('zapret2'));
		zapret.option(form.Flag, 'enabled', _('Enable zapret2'));
		const preset = zapret.option(form.ListValue, 'preset', _('Preset'));
		if (preset && typeof preset.value === 'function')
			(data.catalog && data.catalog.presets || []).forEach(function(item) {
				preset.value(item.id, item.name || item.id);
			});

		const root = map.render();
		if (data.error)
			return Promise.resolve(root).then(function(node) {
				return E('div', {}, [ E('p', { 'class': 'alert-message' }, String(data.error)), node ]);
			});
		return root;
	}
});
