# Shum

Shum — сервис управления обходом DPI в стиле [zapret2](https://github.com/bol-van/zapret2) и прозрачным MTProto-прокси для Telegram на роутерах **OpenWrt**, с веб-панелью LuCI.

Проект собирается в два пакета OpenWrt:

- **`shum`** — демон и CLI на Rust (`shumd`, `shumctl`), встроенный `nfqws2`, Lua-стратегии, фейковые TLS/QUIC/STUN-блобы, списки доменов/IP, init-скрипт `procd`, hotplug-скрипт файрвола и утилита обновления `shum-update`.
- **`luci-app-shum`** — 5 вкладок в LuCI (*Обзор*, *Статус*, *Настройки*, *Списки*, *Логи*) с русским/английским интерфейсом и бэкенд `rpcd` (`luci.shum`).

Telegram-прокси принимает raw obfuscated2 и обычный MTProto от клиентов в LAN (включая медиа-DC) и пускает трафик через 4-уровневую цепочку транспортов без внешних воркеров: прямой пул WebSocket с domain fronting (`sprinthost.ru`), мультиплексирование Cloudflare HTTP/2 `/api`, балансировщик Cloudflare WebSocket (`*.co.uk`) и прямой TCP-резерв. Сокеты в пуле проверяются перед переиспользованием и поддерживаются пингами WebSocket, а при простое переподключение откладывается до следующих клиентских данных. Также поддерживается явный режим MTProto (`dd` и Fake-TLS `ee`).

### Быстрая установка одной командой по SSH

Выполните на роутере OpenWrt (`aarch64_cortex-a53`):

```sh
wget -qO- https://raw.githubusercontent.com/zlaer/Shum/master/scripts/install.sh | sh
```

Скрипт [scripts/install.sh](scripts/install.sh) сам определяет `apk` / `opkg`, ставит зависимости (`nftables`, `kmod-nft-queue`, `kmod-nft-nat`), скачивает последний релиз с GitHub, проверяет `SHA256SUMS`, ставит `shum` + `luci-app-shum` (при наличии LuCI) и сохраняет существующий конфиг `/etc/config/shum`. Для конкретной версии добавьте `SHUM_VERSION=0.4.1 sh` (через загрузку файла или `export SHUM_VERSION=0.4.1`).

## Возможности

- **22 стратегии обхода DPI**, портированные из [flowseal/zapret-discord-youtube](https://github.com/flowseal/zapret-discord-youtube) (`general`, `ALT` … `ALT13`, `EXP`, Fake-TLS AUTO, SIMPLE FAKE).
- **Карточный интерфейс LuCI** (русский по умолчанию + переключение на английский в *Быстром управлении*): запуск/остановка/перезапуск, выбор пресета, GameFilter, IPSet, редактор списков доменов и `tg-cidrs` с описаниями, просмотр логов, онлайн-обновление с GitHub Releases и **полное удаление Shum** с подтверждением.
- **Прозрачный перехват Telegram** только для подсетей Telegram (`tg-cidrs`) со счётчиками по каждому DC и транспорту.
- **Маскировка Fake-TLS** от активного зондирования и защита от replay-атак для явного MTProto-прокси.
- Атомарная запись конфигов/списков, кольцевой буфер на 1024 строки логов, CLI `shumctl` (`doctor`, `status`, `logs`, `presets`, `lists`, `update`).
- Детерминированная сборка `.apk` (APKv3) и `.ipk` без необходимости разворачивать полный OpenWrt SDK.

## Telegram в 0.7.1

В LuCI откройте **Настройки → Telegram**. «Авто» включён на новых установках. При обновлении сохраняется выбранный профиль. Если параметр отсутствует, используется `balanced`. Для ручного включения задайте `option media_boost_mode 'auto'` в существующей секции `tg_proxy` файла `/etc/config/shum`.

| Параметр авторежима | Диапазон | Значение 0 |
| --- | --- | --- |
| `auto_reserve_mib` | 0–4096 МиБ | Ориентир в 1/8 ОЗУ, от 16 до 64 МиБ |
| `auto_max_requests` | 0–20 | Лимит запросов HTTP/2 на сессию зависит от памяти и числа ядер |

При нехватке памяти Shum сразу снижает число одновременных запросов. Два замера загрузки CPU от 90% подряд уменьшают лимит примерно вдвое. После трёх замеров ниже 75% при достаточной памяти лимит растёт на один запрос. Интервал в «Авто» составляет 2 секунды. Активные передачи продолжаются. Резерв служит ориентиром для регулировки и не гарантирует жёсткий предел потребления памяти. Остаётся минимум один слот.

При обычной загрузке Telegram может использовать соединение без метки медиадата-центра. Shum определяет интенсивную передачу WebSocket отдельно в каждом направлении по объёму данных. При передаче 256 КиБ за двухсекундное окно буфер в этом направлении растёт с 8 до 16–128 КиБ в зависимости от доступных ресурсов. Спустя 8 секунд без очередного всплеска Shum возвращается к малому буферу при следующей обработке данных. Входящий поток с явной меткой медиа сразу использует увеличенный размер. Маршрут и номер DC сохраняются. Счётчики крупных передач включают данные с момента срабатывания порога. Они не показывают точный размер файла.

Для новых соединений в режиме «Авто» Shum оставляет размеры TCP-буферов под управлением ОС при достаточном запасе ресурсов. В экономичном профиле и при снижении рабочего лимита до трёх запросов или меньше действуют фиксированные размеры. Системные параметры ядра не меняются.

**Статус** показывает скорость получения и отправки по счётчикам прокси, причину последней регулировки и до десяти событий. График хранится только во вкладке браузера. Каждые 5 секунд открытая вкладка получает обновления. На HTTP/2 отображается время до заголовков ответа и ожидание готового ответа перед выдачей клиенту. При сбросе счётчиков или длительной паузе график начинается заново.

Для отката сохраните прежние пакеты и копию `/etc/config/shum` до обновления. Перед запуском старой версии восстановите прежний конфиг. Если копии нет, выберите `balanced` и удалите `auto_reserve_mib` и `auto_max_requests`.

## Требования к роутеру и потребление ресурсов

Замеры потребления ресурсов ниже относятся к более ранней версии. Их проводили на роутере **Cudy WR3000S** (**OpenWrt 25.12.5**, `mediatek/filogic`, 2-ядерный `aarch64_cortex-a53`, 256 MiB RAM, 44.2 MiB `/overlay`):

| Параметр | Требование / Фактическое потребление |
| --- | --- |
| **Версия OpenWrt** | **OpenWrt 24.10+** или **25.12+** с `fw4` (`nftables`) |
| **Архитектура CPU** | Пакеты 0.7.1 для ARM64, ARMv7 и x86_64 перечислены ниже |
| **Пакеты OpenWrt** | `nftables`, `kmod-nft-queue`, `kmod-nft-nat`; для LuCI — `luci-base`, `rpcd-mod-ucode`, `ucode` |
| **Flash (`/overlay`)** | Минимум **10–12 MiB** свободного места (роутеры с 16 MiB SPI-NOR без extroot не подойдут) |
| **Вес на диске** | **`shum`**: **~8.2 MiB** (`shumd` ~5.5 MiB, `shumctl` ~1.8 MiB, `nfqws2` ~601 KiB, Lua/блобы ~314 KiB) + списки `/etc/shum` **~596 KiB**; **`luci-app-shum`**: **~63 KiB**. Итого: **~8.9 MiB** |
| **Размер архивов** | `shum`: **~3.9 MB** (`.apk`) / **~3.7 MB** (`.ipk`); `luci-app-shum`: **~17–18 KB** |
| **Оперативная память (RAM)** | Минимум **128 MiB** на устройстве (свободно не менее **30 MiB** с учётом `/tmp` для скачивания обновлений ~4 MiB), рекомендуется **256 MiB+** |
| **Потребление в работе** | `shumd`: **~7.3 MiB** RAM (`VmRSS`, пик ~7.7 MiB, 3 потока); `nfqws2`: **~2.7 MiB** RAM (`VmRSS`, 1 поток). Итого: **~10 MiB RAM** |
| **Нагрузка на CPU** | **~0%** в простое на 2-ядерном Cortex-A53; единицы процентов при активной прокачке через `nfqws2` / `shum-tg-proxy` |

## Структура репозитория

| Путь | Содержимое |
| --- | --- |
| `crates/shum-core` | Парсер UCI-конфига, компилятор 22 пресетов `nfqws2`, менеджер списков и ресурсов |
| `crates/shum-tg-proxy` | Прозрачный и явный MTProto-прокси + 4 уровня транспортов |
| `crates/shumd` | Демон `shumd` и утилита управления `shumctl` |
| `openwrt/shum` | Манифест пакета `shum`, init-скрипт `procd`, hotplug файрвола, дефолтный UCI |
| `openwrt/luci-app-shum` | LuCI-вьюхи (`overview`, `status`, `settings`, `lists`, `logs`, `i18n`), меню/ACL, `rpcd` |
| `vendor/zapret2` | Исходники `nfqws2` и Lua-библиотеки |
| `vendor/zapret-discord-youtube` | Исходные `.bat`-пресеты и бинарные блобы |
| `scripts` | Скрипты сборки, кросс-компиляции и упаковки APK/IPK |
| `tests/e2e` | Офлайн и live-тесты (opaque-box E2E) |

## Требования для сборки из исходников

- **Rust 1.85+** (тестируется на 1.100) и target `aarch64-unknown-linux-musl`.
- На Windows: [Zig](https://ziglang.org/) и `cargo-zigbuild` для автономной musl кросс-компиляции.
- **Go 1.22+** и **Python 3.10+** для упаковки APKv3 / IPK.

## Сборка

```powershell
# Windows: бинарники под хост и aarch64, nfqws2, APK/IPK, SHA256SUMS
pwsh -File scripts/build-all.ps1
```

```sh
# Linux: aarch64 бинарники, APK/IPK, SHA256SUMS
export CC=/path/to/zig-cc-aarch64 AR=/path/to/zig-ar
./scripts/build-all.sh
```

Артефакты собираются в `dist/`:

```text
dist/aarch64/shumd
dist/aarch64/shumctl
dist/aarch64/nfqws2
dist/aarch64/*.apk
dist/aarch64/*.ipk
dist/aarch64/SHA256SUMS
dist/SHA256SUMS
```

На Linux те же пакеты можно собрать через `scripts/build-all.sh` либо OpenWrt SDK с `openwrt/shum/Makefile` и `openwrt/luci-app-shum/Makefile`.

## Установка на роутер

### Ручная установка

Готовые `.apk` и `.ipk` файлы прикреплены в [GitHub Releases](https://github.com/zlaer/Shum/releases). Скачайте пакеты для точного значения `DISTRIB_ARCH` вашего OpenWrt и сверьте контрольные суммы по `SHA256SUMS`.

**OpenWrt 25.12+ (`apk`):**

```sh
scp dist/aarch64/shum-0.4.3-aarch64_cortex-a53.apk root@192.168.1.1:/tmp/
scp dist/aarch64/luci-app-shum-0.4.3-all.apk root@192.168.1.1:/tmp/
ssh root@192.168.1.1
apk add --allow-untrusted /tmp/shum-0.4.3-aarch64_cortex-a53.apk /tmp/luci-app-shum-0.4.3-all.apk
```

**OpenWrt с `opkg` (`.ipk`):**

```sh
opkg install shum-0.4.3-aarch64_cortex-a53.ipk luci-app-shum-0.4.3-aarch64_cortex-a53.ipk
```

Пакеты **не подписаны** (`--allow-untrusted`). Цели сборки 0.7.1 — `aarch64_cortex-a53`, `aarch64_generic`, `aarch64_cortex-a72`, `aarch64_cortex-a76`, `x86_64` и `arm_cortex-a7_neon-vfpv4` (скрипт установки и `shum-update` определяют архитектуру автоматически). `/usr/bin/shumctl` работает как multicall-обёртка над `/usr/bin/shumd ctl` для экономии flash-памяти роутера.

По умолчанию в конфиге выставлено `shum.global.enabled='0'`, `shum.zapret.block_google_quic='1'` (блокировка QUIC для Google/YouTube чтобы плеер всегда шёл через TCP TLS `zapret2`) и `shum.zapret.watchdog_enabled='0'` (автопереключение пресета по расписанию при двойном сбое). Откройте **LuCI → Services → Shum → Overview**, включите нужные модули, выберите пресет (или проверьте в **Tester**) и нажмите **Save & Apply**.

Дополнительно в LuCI:
- **Tester**: автотест пресетов (с опциональным своим доменом) и **Telegram Transport Tester** (Direct WS, Fronting, CF H2, CF WS с выбором лучшего CF-домена и Happy-Eyeballs 300ms race).
- **Lists**: кнопка **Обновить списки и tg-cidrs** обновляет подсети Telegram и базовые списки доменов с сохранением обязательных доменов.
- **Settings**: экспорт и восстановление полной конфигурации (`/etc/config/shum` + списки) одним JSON-бэкапом.

## Обновление и удаление с роутера

Shum включает встроенный обновлятор (`/usr/bin/shum-update` и `shumctl update`), а также карточку **Обновления** на вкладке *Overview*:

```sh
# Проверить установленную и последнюю версию в GitHub Releases
shum-update --check

# Скачать, проверить SHA256SUMS и обновиться с сохранением /etc/config/shum и пользовательских списков
shum-update --yes
```

В веб-интерфейсе установка запускается фоновой задачей (поскольку скачивание и установка на роутере дольше 20-секундного XHR-таймаута LuCI):

- `luci.shum update` копирует `/usr/bin/shum-update` в `/var/run/shum-update/`, запускает процесс в фоне и сразу отвечает `{"ok":true,"started":true}`.
- Прогресс (`metadata`, `downloading` со счётчиком байт, `installing`, `restarting`, `done`/`failed`) пишется в `/var/run/shum-update/state.json` и опрашивается через `luci.shum update_status`.
- `luci.shum check_update` кэширует успешный запрос на `SHUM_UPDATE_CHECK_TTL` секунд (по умолчанию `120`) и ограничивает ожидание `SHUM_UPDATE_CHECK_TIMEOUT` (`12` с). Поведение переопределяется переменными `SHUM_UPDATE_RUN_DIR`, `SHUM_UPDATE_CHECK_TTL`, `SHUM_UPDATE_CHECK_TIMEOUT`, `SHUM_UPDATE_STATE` и `SHUM_UPDATE_ASSET_TIMEOUT`.

**Полное удаление:** на вкладке *Overview* в карточке **Удалить Shum** нажмите *Удалить Shum* → *Подтвердить удаление*. Фоновый скрипт остановит и отключит сервис, удалит правила `nftables`, пакеты `luci-app-shum` и `shum`, `/etc/config/shum` и `/etc/shum`.

Для смены версии перед сборкой релиза используйте `python scripts/bump-version.py --set X.Y.Z`.

## Пресеты

Список пресетов портирован из `general*.bat` (`zapret-discord-youtube`). Выбрать стратегию можно в *Overview* (*Быстрое управление*), *Settings* или через UCI:

```sh
uci set shum.zapret.preset='alt12'
uci commit shum
/etc/init.d/shum restart
```

`alt12` проверен на Cudy WR3000S / OpenWrt 25.12.5: стабильно открываются страницы YouTube, видео-CDN и обычный HTTPS. Эффективность стратегий зависит от провайдера и региона — при подборе проверяйте конфиг через `shumctl nft-gen` и `shumd --check`.

Из апстрима пока не портированы `ALT14`, `FAKE TLS AUTO ALT4` и `YouTube WS*`.

## Безопасность и экстренный откат

При включённом `zapret` трафик идёт через очередь `nfqws2`. Неподходящий пресет или ошибка в очереди может нарушить доступ к сети. Команды быстрого отключения по SSH:

```sh
uci set shum.global.enabled='0'
uci commit shum
/etc/init.d/shum stop
nft delete table inet shum_zapret 2>/dev/null || true
fw4 check
```

Для тестирования только Telegram-прокси задайте `shum.zapret.enabled='0'` и включите `shum.tg_proxy.transparent_enabled='1'` — правила `fw4` будут перехватывать исключительно подсети `tg-cidrs`.

## Тесты

```sh
cargo test --offline --workspace
python tests/e2e/run_e2e.py --mode offline
```

Офлайн-набор включает юнит-тесты и E2E-сценарии (конфиг, пресеты, MTProto-прокси, LuCI-вьюхи, `rpcd`, упаковка APK/IPK). Live-тесты против роутера:

```sh
python tests/e2e/run_e2e.py --mode live --router-host 192.168.1.1 --router-user root
```

Live-набор делает снимок состояния UCI/nftables до запуска и восстанавливает его по завершении; перед запуском на боевом роутере проверьте `tests/e2e/lib/router_safety.py`.

## Лицензия

MIT. Сторонние компоненты сохраняют оригинальные лицензии: `vendor/zapret2/LICENSE.txt` и `vendor/zapret-discord-youtube/LICENSE.txt`.
