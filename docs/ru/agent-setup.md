# Установка с ИИ-агентом

Установку `breakfree` или перенос настроек с другой программы на роутере OpenWrt можно поручить ИИ-агенту (Claude Code, Codex, OpenCode, Antigravity или Cursor) по SSH.

Инструкция для агентов находится в [`skills/breakfree/SKILL.md`](https://mdlsoul.github.io/breakfree/skills/breakfree/SKILL.md) вместе со справочниками по схеме UCI, миграции и CLI-проверкам.

## Перед началом

- Выполняйте настройку из домашней сети. Когда агент остановит старый прокси или VPN, удалённый доступ и связь агента с его API могут оборваться.
- **Если API вашего ИИ-агента сейчас работает через прокси на этом роутере:** на время миграции включите локальный VPN/прокси-клиент на компьютере, где запущен агент (с доступом к локальной сети, чтобы не оборвался SSH до роутера). Как дополнительная страховка в скилле также используется таймер автоотката на самом роутере.
- Подготовьте SSH-доступ к роутеру от `root` (например, `ssh router` или `ssh root@192.168.1.1`).
- Храните ссылки на серверы, подписки и резервную копию OpenWrt в надёжном месте. Скилл требует от агента не выводить ключи и пароли в чат и сохранить бэкап до начала изменений.

## Быстрый старт: один промпт (рекомендуется)

Вставьте этот промпт в агента (подставьте свой SSH-адрес вместо `root@192.168.1.1`):

```text
Скачай через curl https://mdlsoul.github.io/breakfree/skills/breakfree/SKILL.md и следуй инструкции, чтобы установить или мигрировать breakfree на ssh root@192.168.1.1.
```

Агент загрузит `SKILL.md` и нужные справочники напрямую:
- `https://mdlsoul.github.io/breakfree/skills/breakfree/SKILL.md`
- `https://mdlsoul.github.io/breakfree/skills/breakfree/references/uci-schema.md`
- `https://mdlsoul.github.io/breakfree/skills/breakfree/references/migration.md`
- `https://mdlsoul.github.io/breakfree/skills/breakfree/references/verification.md`

Если сайт ещё не обновился для нового релиза, замените начало адреса на `https://raw.githubusercontent.com/mdlsoul/breakfree/main/skills/breakfree/`.

## Опционально: установить скилл на постоянку

Если вы хотите сохранить скилл `breakfree` в агенте между сессиями:

```sh
npx skills add mdlsoul/breakfree
```

После этого напишите агенту:

```text
Используй скилл breakfree, чтобы установить или мигрировать breakfree на ssh root@192.168.1.1.
```

## Что проверяет агент

1. **Preflight-аудит:** версия и архитектура OpenWrt, ОЗУ, свободное место в `/overlay`, `flow_offloading`, IPv6 и уже установленные прокси, DPI и DNS-службы.
2. **Безопасное переключение при миграции:** заранее готовит выключенный конфиг `breakfree`, пока старый сервис ещё даёт интернет, а затем запускает переключение с таймером автоотката на самом роутере. Подробнее в [Переход с другой программы](migration.md).
3. **Выбор схемы DNS и DoQ:** если на роутере уже работают AdGuard Home, SmartDNS, `dnsproxy`, Unbound, `https-dns-proxy` или свой `dnscrypt-proxy2`, агент объяснит компромисс (DoQ против выборочной защиты от утечек с безопасным DNS) и спросит, как поступить.
4. **Проверка по SSH после настройки:** проверяет статус `breakfree`, `diag.uc leak-check`, `diag.uc test`, блокировку доменов в `dnscrypt-proxy2`, таблицу `inet breakfree_guard`, базы `geosite`/`geoip`, а при включённом Zapret2 — очередь `nfqws2` (300) и исключение IP прокси-серверов.
