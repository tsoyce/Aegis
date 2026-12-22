# Как откатить

Каждый шаг выкладки — со своей проверкой и своим откатом.

| Шаг | Что меняется | Проверка | Откат |
|---|---|---|---|
| Отчёт `aegis report` | ничего | — | не нужен |
| Установка, режим наблюдения | бинарник, `/etc/aegis`, юнит systemd, `/var/lib/aegis`. Фаервол не трогается | `aegis status` → `"enforcing": false`; `nft list tables` — таблицы `inet aegis` нет | `aegis uninstall -purge` |
| Боевой режим (панель «Режим» или `aegis mode enforce`) | появляется таблица `inet aegis` | `nft list table inet aegis`; `aegis ban 192.0.2.1 -for 1m` и снять | `aegis panic` (доли секунды), затем `aegis mode observe` |
| Правила ботов в nginx (`aegis nginx-enable`) | юниты `aegis-nginx.path/.service`, файл `/etc/nginx/conf.d/aegis-bots.conf` и каталог `/etc/nginx/aegis` | экран «Боты»: «действует на N из M сайтов»; `nginx -t` | `aegis nginx-off` — убирает файлы, проверяет `nginx -t`, перезагружает nginx. Вручную: удалить оба пути и `nginx -s reload` |
| Гео (`[geo] enabled = true`) | базы в `/var/lib/aegis/geo` | «Здоровье» → «Страна и сеть» | `enabled = false`, `systemctl restart aegis`; удалить каталог |
| Опыт (`[learn] enabled = true`, v0.5) | таблицы `learn_*` в базе; ночной пересчёт в `sleep_at`. Счёт и баны не меняются (тень) | `aegis learn status`; карточка адреса — блок «Опыт» | `enabled = false`, `systemctl restart aegis`; таблицы можно оставить |
| Баны для контейнеров (`[ban] forward`, v0.8.4, включено сразу) | в таблице `inet aegis` появляется цепочка `forward` | `aegis status` → `"containers": "ok"`; контейнеры и VPN открываются | `forward = false`, `systemctl restart aegis` |
| Сообщения о падении (`aegis alert`, v0.9) | в юните `aegis.service` строки `ExecStopPost`, `WatchdogSec`, `NotifyAccess` | `systemctl show aegis -p WatchdogUSec` → `3min` | вернуть прежний юнит из копии, `systemctl daemon-reload`, `systemctl restart aegis` |
| Забанили не того | — | карточка адреса в панели | `aegis unban IP`, `aegis allow IP` |

## Если панель не открывается (замок, v0.4)

Замок закрыт, а ты не на доверенном месте: на сервере `aegis panel open 1h`
и вход через SSO, или вход через SSH-туннель
(`ssh -L 8790:127.0.0.1:8790 …`, с сервера панель доверена всегда).
Состояние замка — файл `/var/lib/aegis/panel_lock.json`: удалить — замок закрыт.

## Если отрезало доступ

Баны живут в наборах с timeout, поэтому даже без вмешательства истекают
(первый бан — 10 минут). Из консоли хостера:

```bash
aegis panic                         # или без агента, именно в таком порядке:
systemctl stop aegis
nft delete table inet aegis
```

С v0.8.3 работающий агент раз в минуту сверяет таблицу и возвращает её с
банами, если её удалили в обход: `nft delete table` без остановки агента
поможет меньше чем на минуту. `aegis panic` и «Отключить защиту» он уважает.

Таблица Aegis одна и своя; удаление не затрагивает fail2ban, firewalld,
iptables и правила панели.

## Удаление

```bash
aegis uninstall          # остановить, снять правила, удалить бинарник и юнит; настройки и данные оставить
aegis uninstall -purge   # и настройки, и данные
```
