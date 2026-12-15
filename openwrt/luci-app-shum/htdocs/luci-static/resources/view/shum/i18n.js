'require baseclass';

const STORAGE_KEY = 'shum_lang';

const dicts = {
	ru: {
		'Running': 'Работает',
		'Stopped': 'Остановлен',
		'Active': 'Активен',
		'Inactive': 'Неактивен',
		'Idle': 'Ожидание',
		'Unknown': 'Неизвестно',
		'unknown': 'неизвестно',
		'Unavailable': 'Недоступен',
		'disabled': 'выкл.',
		'none': 'нет',
		'Error': 'Ошибка',
		'Done': 'Готово',
		'Saved': 'Сохранено',
		'Saving...': 'Сохранение...',
		'Save': 'Сохранить',
		'Cancel': 'Отмена',
		'Refresh': 'Обновить',

		'Shum overview': 'Обзор Shum',
		'Shum Service': 'Сервис Shum',
		'DPI Bypass': 'Обход DPI',
		'Telegram Proxy': 'Telegram-прокси',
		'Firewall (fw4)': 'Файрвол (fw4)',
		'Version': 'Версия',
		'Start': 'Запустить',
		'Stop': 'Остановить',
		'Restart': 'Перезапустить',
		'Running start...': 'Запуск...',
		'Running stop...': 'Остановка...',
		'Running restart...': 'Перезапуск...',
		'Action failed': 'Ошибка выполнения',
		'Preset': 'Пресет',
		'nfqws2 PID': 'PID nfqws2',
		'Game / IPSet': 'Игры / IPSet',
		'Sessions': 'Сессии',
		'Traffic (in/out)': 'Трафик (вх/исх)',
		'Transports': 'Транспорты',
		'active': 'актив.',
		'total': 'всего',

		'Quick Controls': 'Быстрое управление',
		'Toggle core modules and choose the active zapret2 strategy.': 'Включение модулей и выбор активной стратегии zapret2.',
		'Interface language': 'Язык интерфейса',
		'Service': 'Сервис',
		'Enable Shum': 'Включить Shum',
		'Enable zapret2': 'Включить zapret2',
		'Telegram proxy': 'Telegram-прокси',
		'Transparent LAN proxy': 'Прозрачный LAN-прокси',

		'Updates': 'Обновления',
		'Check GitHub Releases for new Shum and LuCI packages.': 'Проверка новых версий Shum и LuCI в GitHub Releases.',
		'Check for updates': 'Проверить обновления',
		'Update now': 'Обновить сейчас',
		'Checking GitHub Releases...': 'Проверка GitHub Releases...',
		'Version check failed': 'Ошибка проверки версии',
		'New version available: ': 'Доступна новая версия: ',
		'Up to date (': 'Актуальная версия (',
		'Starting update...': 'Запуск обновления...',
		'empty update response': 'пустой ответ обновления',
		'update failed': 'сбой обновления',
		'Contacting GitHub Releases...': 'Подключение к GitHub Releases...',
		'Downloading ': 'Скачивание ',
		'Installing packages...': 'Установка пакетов...',
		'Restarting services...': 'Перезапуск сервисов...',
		'Installing update...': 'Установка обновления...',
		'Updated to ': 'Обновлено до ',
		'. Reload the page to see the new version.': '. Обновите страницу для применения новой версии.',
		'unknown error': 'неизвестная ошибка',
		'Update failed: ': 'Ошибка обновления: ',
		'update job disappeared': 'фоновая задача обновления пропала',
		'update is taking too long, check the Logs tab': 'обновление слишком долгое, проверьте вкладку «Логи»',

		'Uninstall Shum': 'Удалить Shum',
		'Completely remove shum, luci-app-shum, firewall rules, lists, and /etc/config/shum.': 'Полное удаление shum, luci-app-shum, правил файрвола, списков и /etc/config/shum.',
		'Confirm full removal? This deletes shum, luci-app-shum, firewall rules, custom lists, and /etc/config/shum.': 'Подтвердить полное удаление? Будут удалены пакеты, правила файрвола, списки и /etc/config/shum.',
		'Confirm uninstall': 'Подтвердить удаление',
		'Starting full uninstall...': 'Запуск полного удаления...',
		'Uninstall failed': 'Ошибка удаления',
		'Uninstalling Shum... Removing packages, firewall rules, and configs.': 'Удаление Shum... Сносим пакеты, правила файрвола и конфиги.',

		'Shum status': 'Статус Shum',
		'Service & Runtime': 'Сервис и процессы',
		'DPI Configuration': 'Настройки DPI',
		'IP set mode': 'Режим IPSet',
		'Game filter': 'Фильтр игр',
		'Active / Total': 'Актив. / Всего',
		'Passthrough / Errors': 'Транзит / Ошибки',
		'Traffic (in / out)': 'Трафик (вх / исх)',
		'Telegram Transports': 'Транспорты Telegram',
		'Telegram per-DC stats': 'Статистика по DC Telegram',
		'Connections': 'Соединения',
		'In': 'Входящий',
		'Out': 'Исходящий',
		'Errors': 'Ошибки',

		'Domain and IP lists': 'Списки доменов и IP',
		'Edit custom domain hostlists and IP/CIDR sets. Saving validates entries and reloads Shum automatically.': 'Редактирование пользовательских списков доменов и IP/CIDR. Сохранение проверяет записи и перезапускает Shum.',
		'entries': 'записей',
		'Save failed': 'Ошибка сохранения',
		'Saved (reload pending)': 'Сохранено (ожидает перезапуска)',
		'DPI Bypass • Include Domains': 'Обход DPI • Домены для обхода',
		'Extra domains routed through zapret2 DPI bypass in addition to the built-in list-general. One domain per line.': 'Дополнительные домены для обхода DPI через zapret2 (сверх встроенного list-general). По одному домену на строку.',
		'DPI Bypass • Exclude Domains': 'Обход DPI • Исключения доменов',
		'Domains bypassed by zapret2 without packet modification. One domain per line.': 'Домены-исключения, трафик к которым zapret2 не изменяет. По одному домену на строку.',
		'DPI Bypass • Exclude IPs': 'Обход DPI • Исключения IP',
		'IP addresses and CIDR subnets excluded from zapret2 DPI bypass (local or trusted ranges). One IP or CIDR per line.': 'IP-адреса и подсети CIDR, исключённые из обхода zapret2. По одному IP или CIDR на строку.',
		'Telegram Proxy • Target CIDRs': 'Telegram-прокси • Подсети Telegram',
		'Telegram server IP/CIDR ranges intercepted by fw4 into Telegram Proxy in transparent LAN mode. One IP or CIDR per line.': 'Подсети IP/CIDR серверов Telegram, которые fw4 перехватывает в Telegram-прокси в прозрачном LAN-режиме. По одному IP или CIDR на строку.',
		'Custom List': 'Пользовательский список',
		'One entry per line.': 'По одной записи на строку.',

		'Shum settings': 'Настройки Shum',
		'Configure zapret2 and the transparent Telegram gateway.': 'Конфигурация zapret2 и прозрачного шлюза Telegram.',
		'Global': 'Общие',
		'Log level': 'Уровень логов',
		'Discord UDP fake': 'UDP-фейк Discord',
		'Game UDP fake': 'Игровой UDP-фейк',
		'Game TCP ports': 'Игровые TCP-порты',
		'Game UDP ports': 'Игровые UDP-порты',
		'Extra parameters': 'Доп. параметры',
		'Transparent LAN interception': 'Прозрачный перехват LAN',
		'IPv4 listen address': 'Адрес прослушивания IPv4',
		'IPv6 listen address': 'Адрес прослушивания IPv6',
		'Direct WSS DC redirects': 'Прямые WSS-редиректы DC',
		'Format: <dc>=<ip>, e.g. 2=149.154.167.220': 'Формат: <dc>=<ip>, например 2=149.154.167.220',
		'Custom CF proxy domain (optional)': 'Свой домен CF-прокси (опционально)',
		'Cloudflare Worker domains': 'Домены Cloudflare Worker',
		'Optional *.workers.dev hosts for /apiws fallback': 'Необязательные *.workers.dev хосты для резервного /apiws',
		'WS pool size': 'Размер пула WS',
		'Pool max age (seconds)': 'Время жизни пула (сек)',
		'Cloudflare WS/H2 fallback': 'Резерв Cloudflare WS/H2',
		'Direct TCP fallback': 'Прямой TCP-резерв',
		'Explicit MTProto proxy': 'Явный MTProto-прокси',
		'Explicit listen address': 'Адрес явного прослушивания',
		'MTProto secret': 'Секрет MTProto',
		'Fake TLS domain': 'Домен Fake TLS',

		'Shum logs': 'Логи Shum',
		'Log source': 'Источник логов',
		'Line limit': 'Лимит строк',
		'Filters': 'Фильтры',
		'Log output': 'Журнал',
		'lines': 'строк',
		'No log entries': 'Записей нет',
		'Loading...': 'Загрузка...',

		'Preset Auto-Tester': 'Автотест пресетов',
		'Tests all 22 nfqws2 strategies in an isolated queue without breaking active connections and ranks the top 3 configs.': 'Тестирует все 22 стратегии nfqws2 в изолированной очереди без обрыва текущих соединений и выбирает 3 лучших конфига.',
		'Current preset: ': 'Текущий пресет: ',
		'Ready': 'Готов',
		'Testing': 'Тестируется',
		'Failed': 'Ошибка',
		'Start test': 'Запустить тест',
		'Testing...': 'Тестирование...',
		'Starting test...': 'Запуск теста...',
		'Click Start test to benchmark all presets against YouTube, Video CDN, and Discord.': 'Нажмите «Запустить тест» для проверки всех пресетов на YouTube, видео-CDN и Discord.',
		'Discovering CDN...': 'Поиск узла видео-CDN...',
		'Testing preset ': 'Тестируется пресет ',
		'Test completed: ': 'Тест завершён: ',
		' presets checked': ' пресетов проверено',
		'Top 3 Best Configs': 'Топ-3 лучших конфига',
		'All Tested Presets': 'Все проверенные пресеты',
		'Average latency': 'Средний отклик',
		'Score': 'Доступность',
		'Targets': 'Цели',
		'Apply preset': 'Применить',
		'Applied': 'Применён',
		'Applying...': 'Применение...',
		'Active preset': 'Активный',
		'Rank': 'Место',
		'ms': 'мс',
		'timeout': 'таймаут',

		'Custom target host (optional, e.g. rutracker.org)': 'Свой домен для теста (опционально, напр. rutracker.org)',
		'Telegram Transport Tester': 'Тест транспортов Telegram',
		'Benchmarks direct WS, domain fronting, Cloudflare H2 and Cloudflare WS to find the best fallback domain.': 'Проверяет Direct WS, Domain Fronting, Cloudflare H2 и Cloudflare WS для выбора лучшего домена.',
		'Test Telegram transports': 'Проверить транспорты Telegram',
		'Apply best CF domain': 'Применить лучший CF-домен',
		'Reset CF auto-rotation (20 domains)': 'Сбросить на авто-ротацию (20 доменов)',
		'Block Google QUIC (HTTP/3)': 'Блокировать QUIC для Google/YouTube',
		'Drops QUIC to Google/YouTube so browsers fall back to TCP TLS where zapret2 desync works reliably.': 'Блокирует QUIC для Google/YouTube, чтобы браузеры шли по TCP TLS через desync zapret2.',
		'Auto-failover Watchdog': 'Автопереключение пресета (Watchdog)',
		'Periodically probes targets and switches to a working preset if DPI bypass stops working twice in a row.': 'Периодически проверяет доступность целей и переключает пресет при 2 сбоях подряд.',
		'Watchdog interval (seconds)': 'Интервал проверки Watchdog (сек)',
		'Recommended: 4': 'Рекомендуется: 4',
		'Recommended: leave empty for auto-rotation of 20 domains': 'Рекомендуется: оставить пустым для авто-ротации 20 доменов',
		'Apply Telegram recommendations': 'Применить рекомендации Telegram',
		'Telegram recommendations applied (pool_size=4, auto-rotation)': 'Рекомендации применены (pool_size=4, авто-ротация)',
		'Backup & Restore': 'Резервное копирование и восстановление',
		'Export or restore /etc/config/shum and all custom lists as one JSON file.': 'Экспорт и восстановление /etc/config/shum и всех пользовательских списков одним JSON-файлом.',
		'Export backup (JSON)': 'Экспорт бэкапа (JSON)',
		'Import backup': 'Импортировать бэкап',
		'Backup restored, reloading...': 'Бэкап восстановлен, перезапуск...',
		'Select a .json backup file first.': 'Сначала выберите .json файл бэкапа.',
		'Update lists & tg-cidrs': 'Обновить списки и tg-cidrs',
		'Updating lists from upstream...': 'Обновление списков из upstream...',
		'Lists updated: ': 'Списков обновлено: ',
		'Media boost mode': 'Ускорение загрузки медиа Telegram',
		'Controls parallel HTTP/2 media lanes, pipelining depth, and socket buffers for Telegram downloads.': 'Управляет числом параллельных H2-каналов, глубиной пайплайна и размером буферов для скачивания медиа в Telegram.',
		'Economy (low RAM)': 'Экономный (минимум RAM)',
		'Balanced (recommended)': 'Сбалансированный (рекомендуется)',
		'Extreme (max speed)': 'Экстремальный (максимум скорости)',
		'Auto-detect blocked sites': 'Авто-детект заблокированных сайтов',
		'Automatically detects DPI-blocked domains (retransmissions, RST, redirects) and appends them to list-auto.txt.': 'Автоматически определяет заблокированные DPI домены (ретрансмиссии, RST, редиректы) и добавляет их в list-auto.txt.',
		'Auto-detect failure threshold': 'Порог сбоев для авто-детекта',
		'Failed connection attempts within the time window before adding a domain (1-20).': 'Число неудачных попыток за окно времени до добавления домена в список (1-20).',
		'Auto-detect time window (seconds)': 'Окно времени авто-детекта (сек)',
		'Time window in seconds in which failed attempts are counted (5-600).': 'Интервал в секундах для подсчёта сбоев одного домена (5-600).',
		'DPI Bypass • Auto-Detected Domains': 'Обход DPI • Авто-найденные домены',
		'Domains automatically discovered by nfqws2 on DPI failure (also active when auto-detect is off). Editable; Clear empties the list.': 'Домены, автоматически найденные nfqws2 при сбоях DPI (работают и при выключенном детекторе). Можно редактировать или очистить.',
		'Clear': 'Очистить'
	},
	en: {}
};

let cachedLang = null;

return baseclass.extend({
	getLang: function() {
		if (cachedLang)
			return cachedLang;
		try {
			if (typeof localStorage !== 'undefined') {
				const saved = localStorage.getItem(STORAGE_KEY);
				if (saved === 'en' || saved === 'ru') {
					cachedLang = saved;
					return saved;
				}
			}
		} catch (e) {}
		cachedLang = 'ru';
		return 'ru';
	},

	setLang: function(lang) {
		const next = (lang === 'en') ? 'en' : 'ru';
		cachedLang = next;
		try {
			if (typeof localStorage !== 'undefined')
				localStorage.setItem(STORAGE_KEY, next);
		} catch (e) {}
		return next;
	},

	tr: function(key) {
		const lang = this.getLang();
		const table = dicts[lang];
		if (table && Object.prototype.hasOwnProperty.call(table, key))
			return table[key];
		return (typeof _ === 'function') ? _(key) : String(key);
	}
});
