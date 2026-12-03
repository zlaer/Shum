## Shum 0.4.1

### Новая вкладка Tester (автоподбор пресетов)
- Добавлена вкладка **Tester** ([tester.js](openwrt/luci-app-shum/htdocs/luci-static/resources/view/shum/tester.js)) и команда `shumctl test-presets` с фоновым RPC `luci.shum.test_presets` / `test_status`.
- Автотест проверяет все 22 стратегии `nfqws2` в изолированной очереди (`qnum=201`, метка `0x10000000`) без перезапуска рабочего `shumd` и без обрыва активных сессий.
- Выводятся карточки **Топ-3 лучших конфига** (по доступности YouTube, видео-CDN `googlevideo.com`, Discord и минимальному отклику) с кнопкой **Применить** в один клик, а также полная таблица всех 22 пресетов.

### Исправления стабильности и установки
- Исправлен двойной рестарт сервиса при применении пресета в `Tester` и исключено зависание «осиротевшего» процесса `nfqws2` на очереди `200` (добавлены ранние обработчики `SIGTERM`/`SIGHUP` в `shumd` и `PR_SET_PDEATHSIG(SIGKILL)` на Linux).
- Добавлен однострочный скрипт установки для OpenWrt:
  `wget -qO- https://raw.githubusercontent.com/zlaer/Shum/master/scripts/install.sh | sh`
- Убрана лишняя плашка «Опасная зона» из карточки удаления Shum в **Обзоре**.

Пакеты: `shum-0.4.1-aarch64_cortex-a53.ipk/.apk`, `luci-app-shum-0.4.1-*.{ipk,apk}`.
