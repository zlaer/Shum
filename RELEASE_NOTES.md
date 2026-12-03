## Shum 0.4.2

### YouTube и Google QUIC (`block_google_quic`)
- Исправлена нестабильная прогрузка YouTube-плеера: для `googlevideo.com` изолирован TCP-профиль `multidisorder:pos=1,midsld` и включена по умолчанию опция `block_google_quic='1'` (`--lua-desync=drop` для QUIC по `list-google.txt`), с переключателем в **Settings**.
- Увеличен потоковый буфер парсера `/watch` CDN-узлов YouTube в тестере пресетов до 2 МБ.

### Telegram-прокси: скорость и диагностика
- Добавлена Happy-Eyeballs гонка (300 мс) между прямым WS и Cloudflare WS с автоматическим cooldown на «зависшем» IP без ожидания полного таймаута.
- Снижена нагрузка idle-цикла `shumd` за счёт счётчиков `stats_seq`/`log_seq`.
- В **Tester** добавлен **Telegram Transport Tester** (`shumctl test-tg`) с замером Direct WS, Domain Fronting, Cloudflare H2 и Cloudflare WS, кнопкой применения лучшего CF-домена и сброса на авто-ротацию 20 доменов.
- В **Settings** добавлены подсказки (`pool_size=4`, авто-ротация) и кнопка **Применить рекомендации Telegram**.

### Надёжность, UI и размер прошивки
- **Multicall `shumd`**: `shumctl` объединён внутрь `shumd` (обёртка 39 Б в `/usr/bin/shumctl`, минус ~2.4 МБ).
- **Быстрый запуск**: `supervise_nfqws2` ждёт появление очереди через `/proc/net/netfilter/nfnetlink_queue` (~0.2 с вместо 1.5 с).
- **Watchdog (`watchdog_enabled='0'`)**: опциональный фоновый контроль доступности DPI с переключением на рабочий пресет из `tester-top.json` при 2 сбоях подряд.
- В **Tester** добавлено поле своего домена (`--target-host`); в **Lists** — кнопка ручного обновления `tg-cidrs` и списков с сохранением обязательных доменов; в **Settings** — **Backup & Restore** (экспорт/импорт конфигурации и списков в JSON).
- Мультиархитектурная сборка и автодетект архитектуры в `install.sh` и `shum-update`: `aarch64_cortex-a53`, `x86_64`, `arm_cortex-a7_neon-vfpv4`.

Пакеты: `shum-0.4.2-*.{ipk,apk}`, `luci-app-shum-0.4.2-*.{ipk,apk}`.
