## Shum 0.5.0

### Авто-детект заблокированных сайтов (`list-auto`)
- Добавлен опциональный режим автоматического обнаружения DPI-блокировок (`auto_hostlist = 0` по умолчанию) на базе `--hostlist-auto` в `nfqws2` (`auto_hostlist_fail_threshold`, `auto_hostlist_fail_time`).
- Живой список ведётся в RAM (`/var/run/shum/list-auto.txt`), чтобы не изнашивать flash роутера, и синхронизируется с `/etc/shum/lists/list-auto.txt` при изменении и остановке сервиса; накопленный `list-auto.txt` продолжает применяться даже при отключённом авто-поиске.
- В LuCI добавлены переключатель и параметры чувствительности (**Настройки -> zapret2**), а также отдельная карточка `list-auto` с редактированием, сохранением и кнопкой **Очистить** (**Списки**).

### Оптимизации производительности, памяти и упаковки
- **Сборка и размер**: включён `[profile.release]` (`opt-level = "s"`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`), сужены фичи `tokio`/`clap`, `nfqws2` собирается с `-Os` и параллельной C-компиляцией; исправлены права `0755` в `etc/hotplug.d/*`.
- **Telegram proxy**: кэширование `DcCounterHandle`, DNS-кэш без аллокаций на lookup, `set.abort_all()` в `connect_addrs_hedged`, батчинг `initial_plain`, `tokio::select!` с `CLIENT_EOF_DRAIN` для `bridge_tcp_reencrypt`, ограниченные cooldown-карты и параллельный `probe_tg_transports`.
- **Демон и `nftables`**: слияние перекрывающихся портов/диапазонов в `fmt_ports` (исправляет `nft -c -f` при `game_filter=all`), `SIGUSR1` resync nftables из `90-shum` без перезапуска `nfqws2`/`tg-proxy`, асинхронный `apply_nft`/`remove_managed_nft`, вынос записи `status.json`/`shum.log` в `spawn_blocking` (`nosync`), кэш `TlsConnector` и потоковое чтение `/watch` в `tester.rs`.
- **LuCI и `rpcd`**: ленивое чтение payload в `luci.shum` без лишних форков, batch `get_lists`, неблокирующий `save_list`, точечное обновление DOM в `status.js`/`logs.js`/`tester.js` и кэш языка в `i18n.js`.

Пакеты: `shum-0.5.0-*.{ipk,apk}`, `luci-app-shum-0.5.0-*.{ipk,apk}`.
