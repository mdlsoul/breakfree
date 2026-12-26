# breakfree для OpenWrt

[English](README.md) | Русский

Маршрутизация трафика на роутере. Для каждого сайта и устройства можно выбрать свой путь: прокси или прямое подключение. Работает сразу для всех устройств дома.

**[Документация](https://mdlsoul.github.io/breakfree/ru/)**

![ChatGPT идёт через прокси-сервер, прямые соединения обрабатывает Zapret2, остальные сайты напрямую](docs/images/ru/routes.svg)

## Установка

Подключитесь к роутеру по SSH и выполните команду:

```sh
wget -qO- https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --core xray --setup-dns --with-nfqws2 --lang ru --preset ru
```

Затем откройте в LuCI **Службы > breakfree**. [Установка и настройка по шагам, с картинками](docs/ru/getting-started.md)

Официальные адреса: этот репозиторий и сайт [mdlsoul.github.io/breakfree](https://mdlsoul.github.io/breakfree/ru/). Других страниц и каналов нет.

- OpenWrt 23.05, 24.10 или 25.12+, от 192 МБ оперативной памяти, около 30 МБ места ([почему столько](docs/ru/faq.md#почему-breakfree-занимает-около-30-мб)).
- Поддерживаются [AmneziaWG](docs/ru/amneziawg.md), [Cloudflare WARP](docs/ru/recipe-warp.md), WireGuard, VLESS, Hysteria2, Trojan, VMess, Shadowsocks, TUIC, NaiveProxy и AnyTLS.

## Что умеет

- [Правила](docs/ru/rules.md): выберите путь для сайта, списка сайтов или устройства.
- [Балансировщики](docs/ru/recipe-spare-server.md): если основной сервер не отвечает, подключится запасной.
- [Защита от утечек](docs/ru/protection.md): если прокси остановится, выбранные сайты не откроются и не увидят ваш обычный адрес. Нужен безопасный DNS роутера.
- [Zapret2](docs/ru/zapret.md): обрабатывает пакеты прямых соединений.
- [Удалённый доступ](docs/ru/servers-and-qr.md): подключайтесь к домашней сети с телефона по QR-коду.

## Инструкции

- [Выбор пути](docs/ru/choose.md): отдельные сайты, весь трафик, устройства, игры, запасной сервер
- [Как это работает](docs/ru/how-it-works.md)
- [Вопросы и проблемы](docs/ru/faq.md)
- [Переход с Passwall2 и других программ](docs/ru/migration.md)
- [Расширенная установка](docs/ru/advanced-install.md): все параметры, ручное подключение репозитория, обновление прошивки, сборка
- [Архитектура](docs/ru/ARCHITECTURE.md) для разработчиков

## Ответственность

breakfree настраивает маршрутизацию трафика на роутерах с OpenWrt. Он предоставляется «как есть», без гарантий. Соблюдайте законы своей страны.

## Лицензия

MIT, см. [LICENSE](LICENSE). Лицензии xray-core, sing-box и Zapret2: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
