# Состояние проекта

Обновлено: 29 ноября 2026.

## Что уже сделано

### Сборка и пакеты

- Windows cross-сборка `aarch64-unknown-linux-musl` починена: `scripts/build-rust.ps1` использует `cargo-zigbuild` и держит кэши Zig внутри `target/zig-cache`, поэтому сборка не зависит от прав на `%LOCALAPPDATA%\zig`.
- ARM-бинарники пересобраны из текущих исходников:
  - `dist/aarch64/shumd` — `9e275b82b43a36ef8744c274bac29e35907933eac1acdc8efb0d33863479d53d`
  - `dist/aarch64/shumctl` — `d4c3d64560cb481af8df8649f1d05d0bd60c6ac3209b78ce9321fcc21881db01`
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

### Роутер Cudy WR3000S / OpenWrt 25.12.5

- Новые `shum` и `luci-app-shum` установлены через `apk add --allow-untrusted`.
- SHA256 установленных `/usr/bin/shumd`, `/usr/bin/shumctl` совпадают с новыми артефактами.
- `shumd --check`, `shumctl doctor --json` (`ok: true`), `fw4 check` — проходят.
- `nfqws2 --version` работает (v1.0.8); сгенерированный набор с `zapret.enabled=1` и TG-перехватом проходит `nft -c -f` без применения. Активный трафик через nfqws2 не пускался.
- LuCI: вход под `root` по HTTP, страница `/cgi-bin/luci/admin/services/shum/status` отдаёт 200; через ubus проверены `status`, `presets`, `get_list`, `logs`, `save_list`, а также отказ на path traversal и неразрешённый `action`.
- IPv6: временный `shumd --tg-proxy-only` слушал `[::1]:1443`, `curl -6 http://[::1]:1443/` соединился (пустой ответ прокси), закрытый порт дал `curl` rc=7. Проверка выполнена в Linux/OpenWrt среде.
- TG-перехват: при `global.enabled=1`, `zapret.enabled=0` установлены правила `fw4 dstnat` только для Telegram CIDR. После отключения VPN на ПК LAN-перехват проверен с временным source-specific правилом: ровно `+1` intercepted, `per_dc={"2":1}`, общий интернет с ПК отвечал 200. Без source-specific правила в счётчик попадает и трафик других LAN-клиентов.
- В UCI выбран пресет `alt11`; `shumd --check` проходит, LuCI `presets` отдаёт `alt11`, выпадающий список в Settings заполняется из каталога. В панели доступны 22 пресета из upstream; новые upstream-пресеты (`ALT14`, `FAKE TLS AUTO ALT4`, `YouTube WS*`) ещё не портированы.
- Откат проверен: сервис остановлен, `shum.global.enabled=0`, автозапуск выключен, таблиц/правил Shum в nftables не осталось, `fw4 check` проходит, интернет с ПК и роутера восстановлен.

## Что осталось

- [ ] Проверить активный **zapret** (nfqws2) на роутере: нужен проверенный под провайдера пресет и согласованное окно с планом восстановления. В текущем прогоне zapret намеренно не включался, чтобы не повторить прошлый инцидент с интернетом. `nfqws2 --version` и `nft -c -f` для сгенерированного набора с `zapret.enabled=1` уже проходят.
- [ ] При желании портировать новые upstream-пресеты: `ALT14`, `FAKE TLS AUTO ALT4`, `YouTube WS`, `YouTube WS2`.
- [x] Репозиторий залит на GitHub: `https://github.com/zlaer/Shum` (ветка `master`, README добавлен).
- [x] Опубликован релиз `v0.1.0` с APK/IPK и `SHA256SUMS`: `https://github.com/zlaer/Shum/releases/tag/v0.1.0`.
- [ ] По желанию добавить CI (Rust-тесты, offline E2E, проверка SHA256-манифестов).
- [x] Подпись APK не делаем: пакеты распространяются как есть, с проверкой SHA256; для GitHub-релизов этого достаточно.

## Текущее состояние роутера

- `shum` и `luci-app-shum` установлены (версия 0.1.0, новые бинарники).
- Сервис остановлен, `shum.global.enabled=0`, автозапуск отключён.
- Активных правил Shum в nftables нет; осталась только штатная таблица `inet fw4`.
- Конфиг `/etc/config/shum` восстановлен после активного теста; в `shum.zapret.preset` выбран `alt11`.
