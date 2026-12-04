## Shum 0.4.3

### Ускорение загрузки медиа в Telegram (`media_boost_mode` + Full-Duplex CF H2)
- Добавлена опция `media_boost_mode` (`economy` | `balanced` по умолчанию | `extreme`) в UCI и LuCI (**Настройки → Telegram-прокси**, включая кнопку **Применить рекомендации Telegram**).
- Добавлен **multi-lane `H2Lane` пул со striping** (до `2/4/6` параллельных HTTP/2-соединений на DC) и стартовый prewarm `DC 2/4` (`1–5` для `extreme`), с полнодуплексным конвейером `bridge_cf_h2` и упорядоченной коалесцированной выдачей ответов клиенту через `BTreeMap`.
- Реализована параллельная гонка **Direct Media WS vs CF H2** и автоматический **EWMA RTT-рейтинг** 20 Cloudflare-доменов (ручной `cf_proxy_domain` сохраняет приоритет #1), исключающие периодические зависания на битом прямом media WS.
- На клиентских и исходящих сокетах выставляются профильные размеры `SO_RCVBUF`/`SO_SNDBUF`, на `bridge_cf_h2` убрано лишнее копирование через `BytesMut::advance` и `Bytes`.

### Производительность сети, прокси, тестера и nftables
- **`shum_zapret` fast-path**: добавлена опция `nfq_packet_cutoff` (`20` по умолчанию) — `ct original packets > 20 return` в `predefrag`/`local_out`, плюс ранний отсев локального трафика роутера в `local_out` (`meta mark != { 0x08000000, 0x10000000 } return`).
- **`nfqws2` собран с `-O2`**: ускорен Lua/DPI-обработчик пакетов (`lua54`, `libnetfilter_queue`, `libmnl`, `nfq2`).
- **Сеть и TLS**: `Socket2OutboundConnector::connect_one` переведён на `tokio::net::TcpSocket`, добавлены hedged-гонка разрешённых IP (`150 ms`), 300s DNS-кэш + фоновый pre-resolve, кэш 512 TLS-сессий, предынициализация `cf_ws_pool` и быстрый `1200 ms` fail-fast для мёртвого `passthrough`.
- **`tester.rs`**: добавлены кэш YouTube CDN (`/var/run/shum-test/cdn_cache.json`, TTL `600 s`) и 2 параллельных воркера с изолированными очередями/метками (ускорение проверки 4 пресетов на роутере почти в 2 раза).
- **Демон и LuCI RPC**: ограничены потоки Tokio (`clamp(2, 4)`), включён компактный JSON `status.json`, fast-path `cat /var/run/shum/status.json` в `luci.shum` (`10x` за `0.17 s`), а `shum.log` пишется без тысячи строковых аллокаций.

Пакеты: `shum-0.4.3-*.{ipk,apk}`, `luci-app-shum-0.4.3-*.{ipk,apk}`.
