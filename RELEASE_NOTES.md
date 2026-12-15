## Shum 0.6.0

### Новые функции
- **Фильтр LAN-устройств и подсетей**: режимы `all` / `include` / `exclude` с поддержкой IPv4, IPv6, CIDR и MAC-адресов (`client_filter_mode`, `client_ips`, `client_macs`) и генерацией правил `nftables` (`shum_zapret`, `shum_tg`, `fw4`).
- **Расширенная диагностика (`doctor`) и детект Flow Offloading**: `shumctl doctor` и новая карточка в LuCI (**Статус**) проверяют `nfqws2`, `nft`, `nfqueue`, активные таблицы и предупреждают, если включённый OpenWrt Software/Hardware Flow Offloading может обходить `nfqws2`.
- **Генератор `ee`-секрета и ссылок `tg://proxy`**: `shumctl tg-link` и блок в LuCI (**Настройки**) генерируют случайный Fake-TLS `ee`-секрет и ссылку `tg://proxy` в один клик.
- **Быстрая проба одного сайта (`probe`)**: `shumctl probe <host>` и форма **Быстрая проверка сайта** во вкладке **Тестер** за ~2 с сравнивают прямое соединение с обходом через Shum и позволяют добавить сайт в `list-general-user`.
- **Автообновление списков (`lists_update_interval_hours`) и live-перезагрузка (`SIGUSR2`)**: обновление списков из UI/CLI/таймера применяет `SIGHUP` к `nfqws2` и обновляет `nftables` для `tg-cidrs` без обрыва активных сессий `tg-proxy`.
- **Телеметрия Telegram**: в `TgProxyStats` и LuCI (**Статус**) добавлены `upstream_redials`, `pool_stale`, `h2_requests`, `masked` и топ-3 лучших Cloudflare-домена с EWMA RTT.

### Оптимизации, сборка и исправления
- **Исправлен конфликт `auto_hostlist` и YouTube (`googlevideo.com`)**: `--hostlist-auto` вынесен в профиль после изолированного `googlevideo.com` (`multidisorder:pos=1,midsld`) с явным исключением `list-google.txt` и `googlevideo.com`; очистка при синхронизации `list-auto.txt`.
- **Уменьшен размер бинарников (~460 KiB) и время старта**: `ipset-all.txt.backup` сжат `miniz_oxide` в `build.rs` с ленивой распаковкой через `OnceLock`; `nfqws2` пересобран с `-flto=thin -fno-unwind-tables -Wl,--icf=safe`; убрано `CFLAGS: -O2` в CI; `probe_appdata_len` вынесен в фон, `ensure_required_bin_assets` проверяет только нужные блобы.
- **Ускорен `shum-tg-proxy`**: `const` bitmask в `ip4_to_dc`/`ip6_to_dc` без аллокаций, общий `Arc<RootCertStore>`, батчинг `WsWriter::send_binary_batch`, переиспользование буферов `WsReader`, zero-copy `verify_client_hello`, ленивый `FakeTlsStream::scratch`, гарантированный `flush()`, `std::sync::Mutex` для не-async карт, single-flight DNS, `SO_KEEPALIVE`, лимит 512 сессий и параллельный `probe_tg_transports` / `discover_live_cdn`.
- **LuCI, `rpcd`, `shum-update` и CI**: `shumctl lists dump --json` (1 форк вместо 5), оптимизирован POSIX-shell в `rpcd` и `shum-update`, исправлен `$REL_SUBDIR` в `verify_asset` для `x86_64`/`armv7`, фильтр и автообновление логов, пауза поллинга в скрытой вкладке и параллельный CI.

Пакеты: `shum-0.6.0-*.{ipk,apk}`, `luci-app-shum-0.6.0-*.{ipk,apk}`.
