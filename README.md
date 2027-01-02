![Shum — OpenWrt и LuCI](docs/shum.svg)

<p align="center">
  <a href="https://github.com/zlaer/Shum/releases/latest"><img alt="Последний релиз" src="https://img.shields.io/github/v/release/zlaer/Shum?label=release&amp;color=168874&amp;labelColor=132b40"></a>
  <a href="https://github.com/zlaer/Shum/actions/workflows/release.yml"><img alt="Сборка" src="https://github.com/zlaer/Shum/actions/workflows/release.yml/badge.svg?branch=master"></a>
  <img alt="Пакеты APK и IPK" src="https://img.shields.io/badge/OpenWrt-APK%20%2F%20IPK-196fab?labelColor=132b40">
  <a href="#лицензия"><img alt="Лицензия MIT" src="https://img.shields.io/badge/license-MIT-168874?labelColor=132b40"></a>
</p>

<h1 align="center">Shum для OpenWrt</h1>

<p align="center">
  Прозрачный прокси Telegram и управление обходом DPI на роутере.<br>
  Настройка устройств, списков и профилей через веб-панель LuCI.
</p>

<p align="center">
  <a href="#установка"><b>Установка</b></a> ·
  <a href="https://github.com/zlaer/Shum/releases/latest"><b>Скачать пакеты</b></a> ·
  <a href="#telegram">Telegram</a> ·
  <a href="#диагностика">Диагностика</a> ·
  <a href="#сборка-и-тесты">Сборка</a>
</p>

## Установка

> [!IMPORTANT]
> Перед обновлением сохраните резервную копию в **LuCI → Службы → Shum → Настройки**. Для отката также понадобятся пакеты предыдущей версии.

### 1. Проверьте роутер

Подключитесь к роутеру по SSH и выполните три команды.

```sh
grep -E '^DISTRIB_(RELEASE|ARCH)=' /etc/openwrt_release
df -h /overlay /tmp
free
```

| Что проверить | Ориентир |
| :--- | :--- |
| Прошивка | OpenWrt 24.10 или 25.12 с `fw4` и `nftables` |
| Оперативная память | От 128 МиБ, рекомендуется 256 МиБ и более. Для обновления желательно иметь 30 МиБ доступной памяти |
| Хранилище | 10–12 МиБ свободного места в `/overlay` |
| ARM64 | `aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76`, `aarch64_generic` |
| ARMv7 | `arm_cortex-a7_neon-vfpv4` |
| x86-64 | `x86_64` |

Значение `DISTRIB_ARCH` должно точно совпадать с именем архитектуры. На реальном роутере с Cortex-A53 и OpenWrt 25.12.5 проверены установка и передача файлов. Для остальных архитектур проверена сборка пакетов.

### 2. Установите Shum

Выполните на роутере от имени `root`.

```sh
wget -qO- https://raw.githubusercontent.com/zlaer/Shum/master/scripts/install.sh | sh
```

[Установщик](scripts/install.sh) определит архитектуру и пакетный менеджер, установит зависимости, скачает последний релиз и сверит контрольные суммы. Если на роутере есть LuCI, он также установит веб-панель. Существующий конфиг сохранится.

<details>
<summary><b>Ручная установка APK или IPK</b></summary>

В [GitHub Releases](https://github.com/zlaer/Shum/releases/latest) скачайте основной пакет `shum`, пакет панели `luci-app-shum` и файл `SHA256SUMS`. Перенесите их в `/tmp` на роутере. Если LuCI не используется, достаточно основного пакета и контрольных сумм.

Пакеты не подписаны. Сравните результат `sha256sum` для каждого скачанного пакета со строкой в `SHA256SUMS`. При несовпадении остановите установку.

Ниже приведён пример для **Cortex-A53** и версии **0.7.1**. Выберите один вариант под свой пакетный менеджер и подставьте имена скачанных файлов.

**OpenWrt с apk**

```sh
cd /tmp
apk add --allow-untrusted ./shum-0.7.1-aarch64_cortex-a53.apk ./luci-app-shum-0.7.1-all.apk
```

**OpenWrt с opkg**

```sh
cd /tmp
opkg install ./shum-0.7.1-aarch64_cortex-a53.ipk ./luci-app-shum-0.7.1-aarch64_cortex-a53.ipk
```

Если нужна конкретная версия через установщик, передайте её в переменной `SHUM_VERSION`.

```sh
wget -qO- https://raw.githubusercontent.com/zlaer/Shum/master/scripts/install.sh | SHUM_VERSION=0.7.1 sh
```

Зависимости службы — `nftables`, `kmod-nft-queue`, `kmod-nft-nat`. Для панели также нужны `luci-base`, `rpcd-mod-ucode` и `ucode`.

</details>

### 3. Включите службу

**При первой установке Shum выключен.** Откройте **LuCI → Службы → Shum → Обзор** (Services → Shum → Overview).

1. Выберите нужные модули. Для работы только с Telegram отключите модуль Zapret и оставьте прозрачный прокси включённым.
2. Включите Shum и нажмите **Сохранить и применить**.
3. Откройте **Статус** и проверьте состояние службы. Для проверки скорости запустите скачивание в Telegram с устройства в локальной сети.

<details>
<summary><b>Запуск без LuCI через SSH</b></summary>

Команды запускают службу с текущими настройками. В [стандартном конфиге](openwrt/shum/files/shum.config) включены оба модуля.

```sh
uci set shum.global.enabled='1'
uci commit shum
/etc/init.d/shum enable
/etc/init.d/shum start
shumctl status
```

</details>

## Панель LuCI

| Вкладка | Что можно сделать |
| :--- | :--- |
| **Обзор** | Запустить службу, выбрать пресет, сменить язык, обновить или удалить Shum |
| **Статус** | Проверить скорость, нагрузку на процессор, доступную память и соединения Telegram |
| **Настройки** | Выбрать устройства по IP, подсети или MAC, настроить Telegram, GameFilter и IPSet, создать или восстановить резервную копию |
| **Списки** | Изменить домены и исключения, обновить базовые списки и подсети Telegram |
| **Логи** | Посмотреть сообщения службы и ошибки подключений |
| **Тестер** | Сравнить пресеты и проверить доступность транспортов Telegram |

## Telegram

В прозрачном режиме Shum обрабатывает трафик к подсетям из списка `tg-cidrs`. На устройствах локальной сети не требуется вручную добавлять прокси. Для явного подключения доступны режимы MTProto `dd` и Fake-TLS `ee`.

### Выбор профиля

В **Настройки → Telegram** доступны четыре режима.

| Режим | Когда выбрать |
| :--- | :--- |
| **Авто** | Для повседневной работы. Shum учитывает нагрузку на процессор и доступную память |
| **Экономный** | Когда важнее оставить больше ресурсов другим службам |
| **Сбалансированный** | Когда нужны постоянные настройки со средней параллельностью |
| **Максимальный** | Для проверки высокой параллельности на производительном роутере |

При новой установке выбран **«Авто»**. Обновление сохраняет прежний профиль. Для старого конфига без `media_boost_mode` используется `balanced`.

**Как читать график.** Во вкладке «Статус» показана суммарная скорость прокси в обоих направлениях. График охватывает последние 60 замеров, около пяти минут. История хранится в браузере. В скрытой вкладке опрос приостанавливается. Объём крупных передач WebSocket учитывается с момента их распознавания и может отличаться от размера файла.

<details>
<summary><b>Как работает «Авто» и что можно настроить</b></summary>

Shum проверяет ресурсы каждые две секунды. При нехватке памяти он сразу сокращает число новых параллельных запросов HTTP/2. Два замера загрузки CPU от 90% подряд уменьшают лимит примерно вдвое. После трёх замеров ниже 75% при достаточной памяти лимит вырастает на один запрос. Активные передачи продолжаются.

| Параметр UCI | Диапазон | Что означает 0 |
| :--- | :--- | :--- |
| `auto_reserve_mib` | 0–4096 МиБ | Ориентир в ⅛ ОЗУ, от 16 до 64 МиБ |
| `auto_max_requests` | 0–20 | Верхняя граница запросов HTTP/2 на сеанс зависит от памяти и числа ядер |

Резерв помогает регулировать нагрузку. Он не гарантирует жёсткий предел потребления памяти. Для работы остаётся минимум один слот.

Shum отслеживает загрузку и отправку отдельно. Когда за двухсекундный интервал проходит 256 КиБ, рабочий буфер WebSocket в этом направлении увеличивается с 8 до 16–128 КиБ. Через восемь секунд без очередного всплеска при следующей обработке данных буфер уменьшается. Для входящих соединений с меткой медиа увеличенный размер доступен сразу.

При достаточном запасе ресурсов на многоядерных устройствах Linux управляет TCP-буферами новых соединений. Системные параметры ядра сохраняются. Маршрут уже открытой передачи остаётся прежним.

Для ручного выбора режима через UCI выполните на роутере следующие команды. Перезапуск службы кратковременно прервёт соединения.

```sh
uci set shum.tg_proxy.media_boost_mode='auto'
uci commit shum
/etc/init.d/shum restart
```

</details>

<details>
<summary><b>Транспорты и соединения</b></summary>

Прокси поддерживает обычный MTProto и obfuscated2. В зависимости от типа соединения и доступности серверов Shum использует прямой WebSocket, HTTP/2 для медиасоединений, резервный WebSocket или TCP. Сокеты проверяются перед повторным использованием. После простоя повторное подключение может откладываться до следующего запроса клиента.

В «Статусе» доступны счётчики по дата-центрам, до десяти последних изменений лимитов и время ожидания ответа HTTP/2. «Тестер» проверяет установление соединений. Для оценки скорости передачи нужен реальный файл.

</details>

## Диагностика

| Задача | Команда на роутере |
| :--- | :--- |
| Состояние службы и счётчики | `shumctl status` |
| Проверка компонентов и очереди пакетов | `shumctl doctor` |
| Журнал событий | `shumctl logs` |
| Доступные пресеты | `shumctl presets` |
| Проверка конфигурации | `shumd --check` |
| Просмотр правил файрвола | `shumctl nft-gen` |
| Проверка транспортов Telegram | `shumctl test-tg --dc 2` |

> [!NOTE]
> **Flow Offloading is active** означает, что Shum обнаружил ускорение сетевого трафика в OpenWrt. Часть пакетов может проходить мимо `nfqws2`. Само предупреждение не подтверждает сбой. Если нужные сервисы работают, менять настройки только из-за этого сообщения не требуется.

<details>
<summary><b>Пресеты и выбор стратегии</b></summary>

Shum включает 22 стратегии на базе [zapret2](https://github.com/bol-van/zapret2) и пресетов [zapret-discord-youtube](https://github.com/flowseal/zapret-discord-youtube). Начальный пресет — `general`. В стандартной конфигурации `block_google_quic` включён, а автоматическое переключение пресетов по расписанию выключено.

Результат зависит от провайдера и региона. Сравните варианты во вкладке «Тестер», затем выберите подходящий в «Обзоре». Пример смены через UCI приведён ниже.

```sh
uci set shum.zapret.preset='alt12'
uci commit shum
/etc/init.d/shum restart
```

</details>

<details>
<summary><b>Как отключить Shum, если пропал доступ к сети</b></summary>

Подключитесь к роутеру по SSH из локальной сети. Следующие команды отключают автозапуск через конфиг, останавливают службу и проверяют конфигурацию файрвола.

```sh
uci set shum.global.enabled='0'
uci commit shum
/etc/init.d/shum stop
fw4 check
```

Если после остановки осталась таблица `shum_zapret`, проверьте её командой `nft list table inet shum_zapret`. Удалить именно эту таблицу можно командой `nft delete table inet shum_zapret`.

</details>

## Обновление и удаление

В **Обзор → Обновления** можно проверить версию и установить новый релиз. Обновление выполняется в фоне и сохраняет конфигурацию и пользовательские списки. При перезапуске Shum текущие соединения могут ненадолго прерваться.

```sh
# Проверить доступную версию
shum-update --check

# Скачать, сверить SHA256SUMS и установить обновление
shum-update --yes
```

**Откат.** Установите сохранённые пакеты старой версии и восстановите её конфигурацию до запуска службы. Для версий без авторежима выберите `balanced` и уберите из конфигурации `auto_reserve_mib` и `auto_max_requests`.

**Полное удаление.** В «Обзоре» выберите **Удалить Shum** и подтвердите действие. Вместе с пакетами удаляются правила Shum, конфигурация `/etc/config/shum` и каталог `/etc/shum` со списками. Сначала экспортируйте резервную копию.

<details>
<summary><b>Файлы и параметры обновления</b></summary>

Панель запускает копию `shum-update` из `/var/run/shum-update/` и получает прогресс через `luci.shum update_status`. Состояние по умолчанию хранится в `/var/run/shum-update/state.json`.

Проверка релиза кэшируется на 120 секунд, время ожидания — 12 секунд. Параметры задаются через `SHUM_UPDATE_CHECK_TTL`, `SHUM_UPDATE_CHECK_TIMEOUT`, `SHUM_UPDATE_ASSET_TIMEOUT`, `SHUM_UPDATE_RUN_DIR` и `SHUM_UPDATE_STATE`.

</details>

## Сборка и тесты

Пакет **`shum`** содержит службу `shumd`, утилиту `shumctl`, `nfqws2`, Lua-стратегии и скрипты OpenWrt. В **`luci-app-shum`** входят интерфейс на русском и английском языках и модуль `rpcd`.

<details>
<summary><b>Сборка из исходников</b></summary>

Понадобятся стабильный Rust с целевой платформой musl, Python 3.10+, Go 1.27 и Zig. В Windows дополнительно используется `cargo-zigbuild`. Точные параметры сборки для всех архитектур приведены в [GitHub Actions](.github/workflows/release.yml).

**Windows · PowerShell**

```powershell
pwsh -File scripts/build-all.ps1 -Arch aarch64_cortex-a53
```

**Linux · Bash**

Пример для ARM64 с подготовленными обёртками Zig из шага **Cross toolchain wrappers** в GitHub Actions.

```sh
rustup target add aarch64-unknown-linux-musl
cargo fetch --locked
export CC=/tmp/zigbin/aarch64-linux-musl-gcc
export AR=/tmp/zigbin/aarch64-linux-musl-ar
ARCH=aarch64_cortex-a53 LINKER=rust-lld ./scripts/build-all.sh
```

Бинарники, пакеты и `SHA256SUMS` появятся в `dist/aarch64/`. Для сборки через OpenWrt SDK доступны манифесты [shum](openwrt/shum/Makefile) и [luci-app-shum](openwrt/luci-app-shum/Makefile).

Перед выпуском новой версии обновите манифесты командой `python scripts/bump-version.py --set X.Y.Z`. Проверить их согласованность можно командой `python scripts/bump-version.py --check`.

</details>

<details>
<summary><b>Тестирование</b></summary>

```sh
cargo test --workspace --locked
node --test tests/luci-performance.cjs
cargo build --locked
python -m pip install cryptography
python tests/e2e/run_e2e.py --mode offline
```

Тесты на реальном роутере временно меняют сетевые настройки. Перед запуском изучите [механизм сохранения и восстановления состояния](tests/e2e/lib/router_safety.py) и подставьте адрес тестового устройства.

```sh
python tests/e2e/run_e2e.py --mode live --router-host 192.168.1.1 --router-user root
```

</details>

<details>
<summary><b>Карта проекта</b></summary>

| Каталог | Назначение |
| :--- | :--- |
| [shum-core](crates/shum-core) | UCI, пресеты, списки и ресурсы |
| [shum-tg-proxy](crates/shum-tg-proxy) | MTProto, транспорты, управление нагрузкой и метрики |
| [shumd](crates/shumd) | Служба и команды `shumctl` |
| [openwrt](openwrt) | Пакеты, интеграция с OpenWrt и панель LuCI |
| [scripts](scripts) | Сборка, упаковка и установка |
| [tests/e2e](tests/e2e) | Сквозные проверки |
| [vendor](vendor) | Исходники сторонних компонентов и пресеты |

</details>

## Лицензия

Shum распространяется под лицензией MIT. Для сторонних компонентов действуют их собственные лицензии — [zapret2](vendor/zapret2/LICENSE.txt) и [zapret-discord-youtube](vendor/zapret-discord-youtube/LICENSE.txt).
