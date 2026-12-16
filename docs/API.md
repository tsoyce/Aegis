# API для сайтов

Сайт и Aegis на одном сервере: запросы идут на `http://127.0.0.1:8790`,
наружу ничего не уходит. У каждого сайта свой токен:

```toml
[[api.sites]]
name = "id"
token = "длинный-случайный-токен"
```

Заголовок: `Authorization: Bearer <токен>`. Ответ — JSON.

## Разделение обязанностей

- **Aegis** видит адрес на всём сервере: SSH, сканеры на соседних сайтах,
  перебор WordPress, поддельные поисковики. Отвечает фаерволом.
- **Сайт** решает про аккаунт: капча, второй фактор, отказ в регистрации,
  блок пользователя. Логины и почту Aegis не получает.

## POST /v1/events

Сайт сообщает о событии. Ответ `202` сразу, обработка — в очереди агента.

```json
{"kind": "login_fail", "ip": "192.0.2.1", "ua": "Mozilla/5.0 …"}
```

`kind`: `login_fail`, `login_ok`, `signup`, `signup_bot`, `reset`, `blocked`.
Вес в счёте: `login_fail` +6 (15 подряд — бан на сервере), `signup_bot` +30,
`blocked` +50. `login_ok` счёт не снимает: иначе перебор разбавляют входами
в свой аккаунт. `user_hash` (хеш логина с солью сайта) принимается, но пока не хранится.

## POST /v1/check

Что сервер знает об адресе. Ответ из памяти агента, без DNS и базы.

```json
{"ip": "192.0.2.1", "ua": "…"}
```

```json
{"ip":"192.0.2.1","score":64,"level":"watch","advice":"step_up",
 "reasons":["ищет уязвимости: /.env (+32)","неверный пароль root по SSH (+32)"],
 "banned":false,"own":false,"bot":"","bot_kind":""}
```

`advice`: `allow` | `step_up` (попросить второй фактор или капчу) | `deny`.

**Fail-open:** сайт ждёт не дольше 150 мс; нет ответа — работает по своим правилам.

```php
$ctx = stream_context_create(['http' => ['method' => 'POST', 'timeout' => 0.15,
    'header' => "Authorization: Bearer $token\r\nContent-Type: application/json\r\n",
    'content' => json_encode(['ip' => $ip, 'ua' => $ua])]]);
$r = @file_get_contents('http://127.0.0.1:8790/v1/check', false, $ctx);
$advice = $r ? (json_decode($r, true)['advice'] ?? 'allow') : 'allow';
```

## GET /v1/ip/{ip}

Профиль адреса, история банов и тот же ответ, что у `/v1/check`.

## Вебхуки (v0.3)

Aegis сам сообщает о событиях на адреса из `[[webhook]]` в конфиге:
`POST` с JSON-телом, подпись — `X-Aegis-Signature: sha256=<hex>`, это
HMAC-SHA256 от тела с общим секретом. Приёмник считает подпись так же и
сравнивает за постоянное время. Если приёмник не ответил, событие теряется:
очередь на 256 событий, агент не ждёт.

```json
{"type": "ban", "at": "2026-12-16T06:00:00Z",
 "data": {"ip": "203.0.113.5", "ttl_s": 600, "score": 96, "reason": "неверный пароль root по SSH ×6", "applied": false}}
```

| type | data |
|---|---|
| `ban` | `ip`, `ttl_s`, `score`, `reason`, `applied` (false — режим наблюдения, «был бы бан») |
| `ban_net` | `net`, `ttl_s`, `reason`, `applied` |
| `ssh_login` | `user`, `ip`, `method`, `key`, `own` — вход с нового адреса |
| `audit` | `who`, `action`, `target`, `note` — действие человека в панели или командной строке |
| `weekly` | `text` — недельный отчёт |
