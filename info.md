# Состояние проекта

Обновлено: 29 ноября 2026.

## Что уже сделано

### Сборка и пакеты

- Windows cross-сборка `aarch64-unknown-linux-musl` починена: `scripts/build-rust.ps1` использует `cargo-zigbuild` и держит кэши Zig внутри `target/zig-cache`, поэтому сборка не зависит от прав на `%LOCALAPPDATA%\zig`.
- ARM-бинарники пересобраны из текущих исходников:
  - `dist/aarch64/shumd` — `2ec380d6f2f3ff48ad12b615911990ba0008554b7b009c10ee4bc022a7beb42f`
  - `dist/aarch64/shumctl` — `5bbcb92aedf45b8c78ba1df3db13fe4ffb15e0f2a5dbb17f11f76d5c029682c5`
  - `dist/aarch64/nfqws2` — без изменений, `957d2567…`
- APK/IPK перепакованы, внутри архивов лежат именно новые ARM-бинарники. Оба `SHA256SUMS` (`dist/` и `dist/aarch64/`) обновлены и сходятся с файлами.

### Тесты

- `cargo test --offline --workspace`: **45 тестов** проходят (15 core, 23 proxy unit, 7 proxy integration).
- Полный offline E2E: **201 из 201 прошли, 0 fail, 0 error, 0 skip**.
- IPv6-путь проверен и локально (`T1-F06-06` проходит после отключения VPN), и на роутере.
- Исправлены причины прежних падений E2E:
  - H2 media: тестовый mock `/api` теперь соответствует протоколу upstream `cf_h2.py` (plaintext MTProto body, без obfs2-заголовка в теле POST).
  - `T2-F06-03` / `T2-F06-01`: неполный или нераспознанный obfs2-заголовок к Telegram DC закрывается сразу, а не уходит в passthrough.
  - `T2-F10-02`: ring-buffer тест больше не ходит в реальный Telegram и не блокируется на невычитанном stdout демона.
  - `shumctl logs --limit` теперь ограничивается 10000 вместо ошибки.
  - Валидация `tg_proxy.secret_hex` принимает все формы, которые понимает парсер: `32-hex`, `dd<32hex>`, `ee<32hex><domainhex>`.
  - Пустой `list dc_redirects ''` явно очищает встроенные DC2/DC4 redirects; тестовые окружения больше не зависят от реальных IP Telegram.
  - `luci.shum`: исправлен `jsonfilter`-синтаксис (`@.name` вместо `@$.name`) и лишний перевод строки при `save_list`; проверено на роутере.
  - LuCI views переведены с `export default` на `return view.extend(...)` — формат, который компилирует реальный LuCI; устранён `SyntaxError: export declarations may only appear at top level of a module`.
  - **Причина падения интернета при включении Shum**: в nftables-правилах очереди стояли `meta mark set 0x40000000` и `notrack` до `queue`. `notrack` ломал conntrack/NAT, а nfqws2 считал промаркированный пакет своим сгенерированным и пропускал его без обработки. Теперь правило — `meta mark != 0x40000000 ... queue num N bypass`, без `notrack`; YouTube и обычный HTTPS заработали.
  - `nfqws2` запускается **до** применения nftables-правил; если он не поднялся, правила не ставятся. При падении nfqws2 правила снимаются (fail-open), чтобы очередь не блокировала интернет.
  - Все runtime-файлы (`nfqws2.conf`, Lua, blobs, hostlists) создаются с режимом `0644`: nfqws2 по умолчанию сбрасывает root-права, и файлы `0600` были для него нечитаемы.

### Роутер Cudy WR3000S / OpenWrt 25.12.5

- Новые `shum` и `luci-app-shum` установлены через `apk add --allow-untrusted`.
- SHA256 установленных `/usr/bin/shumd` (`2ec380d6…`) и `/usr/bin/shumctl` (`5bbcb92a…`) совпадают с новыми артефактами.
- `shumd --check`, `shumctl doctor --json` (`ok: true`), `fw4 check` — проходят.
- Активный **zapret** проверен на роутере с пресетом `alt11`: `nfqws2` работает, правила `queue num 200 bypass` применяются; с ПК открываются `https://www.youtube.com/` (200), `https://example.com/` (200), `https://github.com/` (200). Это после исправления `notrack`/mark-before-queue.
- Проверена перезагрузка роутера: `shum` включён в автозапуск (`/etc/rc.d/S95shum`), после boot сервис и `nfqws2` поднимаются, YouTube снова открывается.
- LuCI: вход под `root` по HTTP, страница `/cgi-bin/luci/admin/services/shum/status` отдаёт 200; через ubus проверены `status`, `presets`, `get_list`, `logs`, `save_list`, а также отказ на path traversal и неразрешённый `action`.
- IPv6: временный `shumd --tg-proxy-only` слушал `[::1]:1443`, `curl -6 http://[::1]:1443/` соединился (пустой ответ прокси), закрытый порт дал `curl` rc=7. Проверка выполнена в Linux/OpenWrt среде.
- LAN-перехват TG проверен с source-specific правилом: ровно `+1` intercepted, `per_dc={"2":1}`, интернет 200. На роутере `tg_proxy.transparent_enabled=0`, потому что Telegram работает через локальный tg-ws-proxy на ПК; при необходимости роутерный перехват можно включить отдельно.
- В UCI выбран пресет `alt12`; `shumd --check` проходит, LuCI `presets` отдаёт `alt12`, выпадающий список в Settings заполняется из каталога. `alt11` грузит сайты, но на этом провайдере не проходит TLS к видео-CDN; `alt12` проходит. В панели доступны 22 пресета из upstream; новые upstream-пресеты (`ALT14`, `FAKE TLS AUTO ALT4`, `YouTube WS*`) ещё не портированы.
- Роутерный Telegram-перехват **выключен** (`tg_proxy.transparent_enabled=0`): при включении Telegram на телефоне и ПК висит «Подключение». Причина — у роутера нет рабочего upstream: прямые WS к `kws*.web.telegram.org`/`.99` и TCP к DC блокируются, CF-домены из upstream (`.co.uk`) не резолвятся, а `.220` отдаёт 404/302, а не WebSocket. Синтетические obfs2-init показывают, что транспортные ветки иногда поднимаются (`DC2/4 via WSS`, `DC1/3/5 via CF WS`), но реальные MTProto-сессии не проходят.
- На ПК локальный TgWsProxy (`127.0.0.1:1443`) работает и использует свой рабочий маршрут; для телефона автоматического роутерного пути сейчас нет без рабочего Cloudflare Worker/домена или VPN/WARP на роутере.
- Аварийный откат проверен: сервис остановлен, `shum.global.enabled=0`, правила Shum удалены, `fw4 check` проходит, интернет восстановлен. После этого Shum снова включён уже с исправленными правилами.

## Что осталось

- [ ] Проверить реальное воспроизведение видео YouTube в браузере (TLS к видео-CDN проходит; scripted-запросы `videoplayback` дают 403/404 из-за токенов, это не сетевая ошибка). Если видео всё ещё не играет — попробовать `alt13`/`exp`/`simple_fake` или QUIC-профиль.
- [ ] Для автоматического Telegram на телефоне нужен рабочий upstream на роутере: Cloudflare Worker/домен, VPN/WARP или проброс на локальный TgWsProxy. Сейчас телефон без локального прокси останется без Telegram; на ПК работает локальный TgWsProxy.
- [ ] При желании портировать новые upstream-пресеты: `ALT14`, `FAKE TLS AUTO ALT4`, `YouTube WS`, `YouTube WS2`.
- [x] Репозиторий залит на GitHub: `https://github.com/zlaer/Shum` (ветка `master`, README добавлен).
- [x] Опубликован релиз `v0.1.0` с APK/IPK и `SHA256SUMS`: `https://github.com/zlaer/Shum/releases/tag/v0.1.0`.
- [ ] По желанию добавить CI (Rust-тесты, offline E2E, проверка SHA256-манифестов).
- [x] Подпись APK не делаем: пакеты распространяются как есть, с проверкой SHA256; для GitHub-релизов этого достаточно.

## Текущее состояние роутера

- `shum` и `luci-app-shum` установлены (0.1.0, актуальные бинарники).
- Shum **включён**: `shum.global.enabled=1`, `shum.zapret.enabled=1`, preset `alt12`, `nfqws2` работает.
- Роутерный TG-перехват **выключен** (`tg_proxy.transparent_enabled=0`), иначе Telegram на устройствах висит «Подключение»; на ПК Telegram идёт через локальный TgWsProxy.
- В nftables активна таблица `inet shum_zapret` с conntrack-safe очередью; YouTube-страницы, видео-CDN и обычный HTTPS с ПК работают.
- Автозапуск Shum включён (`/etc/rc.d/S95shum`), перезагрузка проверена.
