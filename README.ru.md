<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme-hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/readme-hero-light.svg">
  <img alt="breakfree для OpenWrt" src="docs/images/readme-hero-light.svg">
</picture>

[![Release](https://img.shields.io/github/v/release/mdlsoul/breakfree?color=238636)](https://github.com/mdlsoul/breakfree/releases/latest)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-23.05%20%7C%2024.10%20%7C%2025.12%2B-0969da)](https://openwrt.org/)
[![Stack](https://img.shields.io/badge/stack-ucode%20%2B%20fw4%20%28zero%20Lua%29-6e40c9)](docs/ru/ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-57606a)](LICENSE)

[English](README.md) | Русский | [Документация](https://mdlsoul.github.io/breakfree/ru/) | [Архитектура](docs/ru/ARCHITECTURE.md)

Маршрутизация трафика на роутере с OpenWrt. Для каждого сайта, списка или устройства в сети можно выбрать свой путь: через прокси, напрямую или через встроенный Zapret2.

Поддерживает **xray**, **sing-box**, **AmneziaWG**, **Cloudflare WARP** и **Zapret2**. Работает на `ucode` и `fw4`/nftables без Lua и без установки VPN-клиентов на устройства.

## Установка

- **OpenWrt:** 23.05, 24.10 или 25.12+ (`opkg` / `apk`) с LuCI
- **Ресурсы:** от 192 МБ ОЗУ и от 31 МБ свободно (`xray`), 47 МБ (`sing-box`), 61 МБ (оба)
- **Архитектуры:** `aarch64`, `x86_64`, `armv7`, `mipsel_24kc`, `riscv64`

Выполните по SSH от `root`:

```sh
wget -qO- https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --core xray --setup-dns --with-nfqws2 --lang ru --preset ru
```

Затем откройте в LuCI **Службы > breakfree**. Пока вы не включите или не добавите правило с прокси, трафик идёт напрямую.

Основные флаги установщика ([все параметры](docs/ru/advanced-install.md)):

| Флаг | Что делает |
| --- | --- |
| `--core xray \| sing-box \| both` | Выбор движка прокси |
| `--setup-dns` | Настраивает безопасный DNS (`dnscrypt-proxy2` и `dnsmasq`) при стандартной схеме OpenWrt |
| `--with-nfqws2` | Устанавливает и включает встроенный Zapret2 |
| `--with-awg` | Устанавливает `breakfree-awg` для AmneziaWG и WARP |
| `--preset ru` | Добавляет правила для России, исключения Zapret2 и пресет QUIC/WebRTC |
| `--lang ru` | Устанавливает русский перевод LuCI |

### Установка с ИИ-агентом

Вставьте этот промпт в Claude Code, Codex, OpenCode, Antigravity или Cursor (подставьте свой SSH-адрес вместо `root@192.168.1.1`):

```text
Скачай через curl https://mdlsoul.github.io/breakfree/skills/breakfree/SKILL.md и следуй инструкции, чтобы установить или мигрировать breakfree на ssh root@192.168.1.1.
```

Подробности в [инструкции для ИИ-агентов](docs/ru/agent-setup.md) (при желании скилл можно установить на постоянку через `npx skills add mdlsoul/breakfree`).

## Возможности

- **Правила для сайтов и устройств:** маршрутизация по доменам, `geosite:` / `geoip:`, удалённым спискам, портам и устройствам в LAN (MAC/IP). Правила устройств срабатывают первыми.
- **Защита от утечек:** если прокси остановится, защищённые сайты не откроются напрямую через ваш обычный IP (безопасный DNS + nftables). В строгом режиме блокируется весь транзитный трафик устройств LAN.
- **Встроенный Zapret2:** обрабатывает прямые соединения HTTPS, QUIC и WebRTC, автоматически исключая IP прокси-серверов.
- **Движки и протоколы:** `xray-core` (VLESS, XHTTP, Hysteria2, Trojan, VMess, Shadowsocks, WireGuard), `sing-box` (NaiveProxy, TUIC, AnyTLS), а также AmneziaWG и Cloudflare WARP.
- **Подписки и балансировщики:** автообновление подписок с фильтрами; запасной сервер, минимальная задержка и распределение нагрузки.
- **Серверы на роутере и QR-коды:** Shadowsocks, Hysteria2, VLESS, Trojan, SOCKS5 или HTTP. Для прокси-протоколов, кроме SOCKS5 и HTTP, есть готовые ссылки и QR-коды.
- **Проверка перед применением:** конфиги проверяются во временных файлах (`xray`, `sing-box`, `nft`, `fw4`, `dnscrypt-proxy`) до обновления рабочих правил.

## Документация

Подробные инструкции со скриншотами: [mdlsoul.github.io/breakfree](https://mdlsoul.github.io/breakfree/ru/).

- [Установка и настройка](docs/ru/getting-started.md): первый запуск, добавление нод и правил
- [Установка с ИИ-агентом](docs/ru/agent-setup.md): скилл (`skills/breakfree/SKILL.md`) для установки и миграции по SSH
- [Правила и списки](docs/ru/rules.md): домены, `geosite:` / `geoip:`, удалённые списки, правила для устройств
- [Защита от утечек](docs/ru/protection.md): выборочный и строгий режимы, настройка безопасного DNS
- [Zapret2](docs/ru/zapret.md): пресеты, исключения и свои аргументы `nfqws2`
- [Серверы и QR](docs/ru/servers-and-qr.md): подключение к роутеру с телефона и ноутбука
- [Архитектура](docs/ru/ARCHITECTURE.md): схема трафика, метки nftables, порядок применения, файлы на роутере
- [Вопросы и проблемы](docs/ru/faq.md) · [Обновление и удаление](docs/ru/update.md) · [Безопасность](SECURITY.md)

## Лицензия

Распространяется по лицензии [MIT](LICENSE). Сторонние компоненты (`xray-core`, `sing-box`, Zapret2) распространяются под собственными лицензиями, см. [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
