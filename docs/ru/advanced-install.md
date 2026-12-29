# Другие способы установки и обновления

Для обычной установки хватит [одной команды](getting-started.md#установка-одной-командой). Если уже пользуетесь другим прокси, начните с [перехода на breakfree](migration.md).

## Обновление прошивки OpenWrt

1. Сохраните резервную копию на компьютере. В ней могут быть ключи, поэтому никому её не передавайте.
2. При обновлении прошивки выберите сохранение настроек. Если сервис сборки образа не находит сторонние пакеты, уберите их из заявки на сборку.
3. После перезагрузки повторите команду установки с прежними параметрами. Установщик распознает сохранённые настройки.
4. Откройте **Настройки > DNS**, [проверьте прокси-сервер](nodes.md) и [защиту](protection.md). Только после этого открывайте сайты, которым нельзя показывать ваш обычный адрес.

Чтобы обновить только пакеты, откройте **Настройки > Обновления** или выполните по SSH команду для своей версии OpenWrt.

```sh
# OpenWrt 25.12+
apk update && apk upgrade breakfree luci-app-breakfree luci-i18n-breakfree-ru

# OpenWrt 23.05 / 24.10
opkg update && opkg upgrade breakfree luci-app-breakfree luci-i18n-breakfree-ru
```

## Параметры установщика

Установщик сам определит архитектуру роутера. Если её нет в командах ниже, не устанавливайте сборку для другой архитектуры.

| Параметр | Что изменится при первой установке |
|---|---|
| `--core xray` | Установится xray. Только он поддерживает VLESS с XHTTP |
| `--core sing-box` | Установится sing-box. Кроме Hysteria2, VLESS и других общих протоколов он поддерживает NaiveProxy, TUIC и AnyTLS |
| `--core both` | Установятся оба движка, потребуется больше места |
| `--core none` или без параметра | Ни один движок не установится |
| `--lang ru` | Добавит русский перевод для LuCI |
| `--with-awg` | Сразу установит `breakfree-awg` для [AmneziaWG](amneziawg.md) и [WARP](recipe-warp.md). Можно установить и при первом подключении. Работает с обоими движками. |
| `--with-nfqws2` | Установит и включит Zapret2. По умолчанию он обрабатывает только HTTPS. |
| `--preset ru` | Добавит правила из описания ниже. Для Zapret2 включит пресет HTTPS + QUIC + WebRTC. |
| `--setup-dns` | Попробует настроить безопасный DNS при стандартных настройках OpenWrt |
| `--no-dnscrypt` | Пропустит установку пакета для DNS. Если настраиваете DNS сами, уберите и `--setup-dns`. |
| `--no-luci` | Пропустит установку веб-интерфейса |
| `--feed` | Подключит другой репозиторий. Указывайте только доверенный адрес HTTPS. |
| `--dir` | Возьмёт пакеты breakfree из указанной папки |
| `--force` | Пропустит проверки, в том числе на конфликты и нехватку места |

Пресет для России исключает российские сети из обработки Zapret2. В разделе **Маршрутизация > Профиль** у глобального прокси появится правило `RU Direct`. В выборочном профиле будут семь выключенных правил для сайтов (AI, YouTube, Discord, Telegram, WhatsApp, Social и Media). Перед их включением откройте **Ноды**, нажмите звёздочку рядом с нужным сервером и **Применить**.

Чтобы удалить настройки, копии и ключи из `/etc/breakfree/`, добавьте `--purge` в конец [команды удаления](update.md#удаление). При ошибке восстановления DNS сначала исправьте её, затем повторите удаление.

## Ручное подключение репозитория

Если пользовались установщиком, пропустите этот раздел. На роутере без репозитория breakfree выполните по SSH от имени root команды для своей версии OpenWrt. Они установят breakfree, веб-интерфейс с переводом и xray.

**OpenWrt 25.12+**

```sh
(
set -e
ARCH=$(sed -n '/^[a-z0-9]/{p;q;}' /etc/apk/arch 2>/dev/null || true)
[ -n "$ARCH" ] || ARCH=$(apk --print-arch)
ISA=
case "$ARCH" in
  aarch64_be*) ;; aarch64|aarch64_*) ISA=arm64 ;; x86_64) ISA=amd64 ;;
  armv7|arm_cortex-a7_*|arm_cortex-a9_*|arm_cortex-a15_*) ISA=armv7 ;;
  mipsel_24kc) ISA=mipsle ;; riscv64|riscv64_*) ISA=riscv64 ;;
esac
[ -n "${ISA:-}" ] || { echo "unsupported architecture: $ARCH"; exit 1; }
wget -O /etc/apk/keys/breakfree.pem "https://mdlsoul.github.io/breakfree/breakfree.pem"
echo "https://mdlsoul.github.io/breakfree/packages/${ISA}/packages.adb" > /etc/apk/repositories.d/breakfree.list
apk update
apk add breakfree luci-app-breakfree luci-i18n-breakfree-ru xray-core
)
```

**OpenWrt 23.05 / 24.10**

```sh
(
set -e
ARCH=$(opkg print-architecture | awk '$1=="arch" && $2!="all" && $2!="noarch" {if($3+0>=p){p=$3+0;a=$2}} END{print a}')
ISA=
case "$ARCH" in
  aarch64_be*) ;; aarch64|aarch64_*) ISA=arm64 ;; x86_64) ISA=amd64 ;;
  armv7|arm_cortex-a7_*|arm_cortex-a9_*|arm_cortex-a15_*) ISA=armv7 ;;
  mipsel_24kc) ISA=mipsle ;; riscv64|riscv64_*) ISA=riscv64 ;;
esac
[ -n "${ISA:-}" ] || { echo "unsupported architecture: $ARCH"; exit 1; }
wget -O /tmp/breakfree.pub "https://mdlsoul.github.io/breakfree/breakfree.usign.pub"
mkdir -p /etc/breakfree
usign -F -p /tmp/breakfree.pub > /etc/breakfree/feed-keyid
mv /tmp/breakfree.pub "/etc/opkg/keys/$(usign -F -p /tmp/breakfree.pub)"
echo "src/gz breakfree https://mdlsoul.github.io/breakfree/opkg/${ISA}" >> /etc/opkg/customfeeds.conf
opkg update
opkg install breakfree luci-app-breakfree luci-i18n-breakfree-ru xray-core
)
```

Отдельно настройте [DNS роутера](dns.md). Скачайте списки сайтов и адресов через **Настройки > Геобазы > Обновить сейчас**.

## Сборка из исходников

На компьютере с Linux выполните `sh scripts/build.sh` в папке проекта. Скопируйте подходящие для роутера пакеты из `dist/` и скрипт `scripts/install.sh` в папку `/tmp/bf/` на роутере.

```sh
sh /tmp/bf/install.sh --dir /tmp/bf --lang ru
```

Установите xray или sing-box отдельно.
