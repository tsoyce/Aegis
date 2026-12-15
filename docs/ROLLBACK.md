# Как откатить

Каждый шаг выкладки — со своей проверкой и своим откатом.

| Шаг | Что меняется | Проверка | Откат |
|---|---|---|---|
| Отчёт `aegis report` | ничего | — | не нужен |
| Установка, режим наблюдения | бинарник, `/etc/aegis`, юнит systemd, `/var/lib/aegis`. Фаервол не трогается | `aegis status` → `"enforcing": false`; `nft list tables` — таблицы `inet aegis` нет | `aegis uninstall -purge` |
| Боевой режим (`mode = "enforce"`) | появляется таблица `inet aegis` | `nft list table inet aegis`; `aegis ban 192.0.2.1 -for 1m` и снять | `aegis panic` (доли секунды), затем `mode = "observe"` и `systemctl restart aegis` |
| Забанили не того | — | карточка адреса в панели | `aegis unban IP`, `aegis allow IP` |

## Если отрезало доступ

Баны живут в наборах с timeout, поэтому даже без вмешательства истекают
(первый бан — 10 минут). Из консоли хостера:

```bash
aegis panic                         # или без агента:
nft delete table inet aegis
systemctl stop aegis
```

Таблица Aegis одна и своя; удаление не затрагивает fail2ban, firewalld,
iptables и правила панели.

## Удаление

```bash
aegis uninstall          # остановить, снять правила, удалить бинарник и юнит; настройки и данные оставить
aegis uninstall -purge   # и настройки, и данные
```
