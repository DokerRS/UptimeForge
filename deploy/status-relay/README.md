# UptimeForge status relay

[English](#english) · [Русский](#русский)

## English

### What it is

The hub usually runs somewhere that should not be reachable from the
internet: at home behind NAT, in an office network. The status relay is a
small public server for its status pages. The hub **pushes** signed
snapshots of its status pages **outward** to the relay every interval; the
relay serves the same status page (`/status/<slug>`, the same UI) and JSON
(`/api/public/status/<slug>`) from them. Nothing is opened on the home
router, nothing on the hub listens for the relay.

```
hub (home, NAT) --HTTPS PUT, HMAC-signed--> Caddy :443 --> relay 127.0.0.1:8080 <-- visitors
```

When the hub goes quiet, the relay keeps showing the last snapshot and marks
it stale after `UF_STATUS_STALE` (3 minutes by default). The relay has no
admin UI and no history: only the last snapshot of each page, kept in
`/data/status.json` across restarts.

### Run it

You need a host with a public address, Docker Compose and Caddy (or another
proxy that terminates TLS; Caddy is shown).

1. Point a DNS record (say `status.example.com`) straight at the host — no
   CDN in front of it (see the trust model below).
2. Copy this folder to the host, e.g. to `/opt/uptimeforge-status`.
3. Make the secret shared with the hub (at least 32 bytes):

   ```sh
   mkdir -p secrets
   (umask 077; openssl rand -hex 32 > secrets/status_secret)
   sudo chown 65532:65532 secrets/status_secret   # the container runs as uid 65532
   ```

4. Find the public address the hub's traffic leaves from (on the hub's host:
   `curl -4 https://ifconfig.me`) and put it into `.env`:

   ```sh
   echo "UF_STATUS_PUSH_FROM=203.0.113.10" > .env
   echo "UF_STATUS_DEFAULT=main" >> .env      # optional: "/" opens /status/main
   ```

5. Start it: `docker compose up -d`. It listens on `127.0.0.1:8080` only.
6. Copy `Caddyfile.example` into your Caddy config, replace the domain and
   the hub's address, reload Caddy.
7. Check: `curl https://status.example.com/healthz` answers `ok`.

The secret can also come straight from `UF_STATUS_SECRET`; a file is safer
(it does not show in `docker inspect`).

### Settings (environment)

| Variable | Default | Meaning |
|---|---|---|
| `UF_STATUS_SECRET` / `UF_STATUS_SECRET_FILE` | — (required) | The secret shared with the hub, at least 32 bytes after trimming whitespace. One of the two. |
| `UF_STATUS_LISTEN` | `:8080` | Listen address. |
| `UF_STATUS_DATA` | `/data/status.json` | Where the pages are kept across restarts. |
| `UF_STATUS_STALE` | `3m` | A page is stale without a push for this long. |
| `UF_STATUS_DEFAULT` | — | The slug `/` redirects to; empty: `/` is 404. |
| `UF_STATUS_TRUST_PROXY` | `false` | Take the client address from `X-Forwarded-For`. |
| `UF_STATUS_TRUSTED_PROXIES` | `127.0.0.0/8, ::1` | The peers whose `X-Forwarded-For` counts (CIDRs or addresses, comma-separated). Needs `UF_STATUS_TRUST_PROXY=true`. `compose.yml` sets it to its network's gateway. |
| `UF_STATUS_PUSH_FROM` | — (anyone) | Where pushes may come from (CIDRs or addresses, comma-separated); anything else gets 403 before its body is read. |
| `UF_DEBUG` | — | Debug logging. |

### Trust model

- **Pushes are signed.** Every push carries its time and an HMAC-SHA256 of
  time, method, slug and body; the relay refuses a wrong signature, a time
  more than 5 minutes off, and a replay (every push of a page must be newer
  than the last one). Without the secret nobody can change a page.
- **Keep 8080 on loopback.** The relay believes `X-Forwarded-For` only from
  its trusted proxies; the compose file publishes the port on `127.0.0.1`
  only, so the proxy on this host is the only way in.
- **Set `UF_STATUS_PUSH_FROM` to the hub's address**, and keep the Caddy
  `remote_ip` rule to the same address: then nobody else can even start a
  push, so nobody can use up the slots and failure limits the hub's pushes
  need. **Never put the proxy's own address** (or the docker gateway) into
  `UF_STATUS_PUSH_FROM`: every visitor comes through it.
- **Push to a non-CDN origin.** Behind a CDN every request comes from the
  CDN's addresses, so neither the `remote_ip` rule nor the allowlist can
  tell the hub from anyone else. Point the hub at a name that resolves to
  this host directly.
- If the hub's home address changes now and then, update `.env` and the
  Caddyfile when it does (or allow the ISP's range). Leaving
  `UF_STATUS_PUSH_FROM` empty still keeps pages safe (the signature), but
  anyone can then make the hub's pushes wait or fail for a while.

- **IPv6 egress.** If the relay's name has an AAAA record and the hub's host has IPv6, pushes may leave from the hub's IPv6 address, which `UF_STATUS_PUSH_FROM` and the Caddy rule do not list (403). Either publish no AAAA record for the relay's name, or add the hub's IPv6 /64 to `UF_STATUS_PUSH_FROM` and to the Caddy `remote_ip` rule.
- **Caddy in a container.** The compose file expects Caddy on the host: it reaches the relay at `127.0.0.1:8080`, and the relay sees the proxy as its network's gateway (`10.250.250.1`, set in `UF_STATUS_TRUSTED_PROXIES`). A Caddy in another container connects from a different address: put it on the `status` network, change `UF_STATUS_TRUSTED_PROXIES` to its address and proxy to `status:8080`, and still do not publish 8080 on a public address.

### Pointing the hub

The hub side is in Settings → Status pages → "Publish through a relay" (`status_relay` in the hub's config): the relay's URL (`https://status.example.com`), the same secret, the pages to publish and the push interval. See [docs/status-relay.md](../../docs/status-relay.md).

### Upgrading and data

`docker compose pull && docker compose up -d`. The pages live in the
`status-data` volume; losing it only means the pages are empty until the
hub's next push.

## Русский

### Что это

Хаб обычно стоит там, куда из интернета ходить не должны: дома за NAT, в
офисной сети. Ретранслятор статуса — маленький публичный сервер для его
страниц статуса. Хаб сам **отправляет наружу** подписанные снимки страниц
каждые N секунд; ретранслятор показывает по ним ту же страницу
(`/status/<slug>`, тот же интерфейс) и JSON (`/api/public/status/<slug>`).
На домашнем роутере ничего не открывается, хаб ничего не слушает для
ретранслятора.

```
хаб (дома, NAT) --HTTPS PUT, подпись HMAC--> Caddy :443 --> ретранслятор 127.0.0.1:8080 <-- посетители
```

Если хаб замолчал, ретранслятор продолжает показывать последний снимок и
через `UF_STATUS_STALE` (по умолчанию 3 минуты) помечает его устаревшим.
Админки и истории нет: только последний снимок каждой страницы, он хранится
в `/data/status.json` и переживает перезапуск.

### Запуск

Нужен сервер с публичным адресом, Docker Compose и Caddy (или другой прокси
с TLS; пример — для Caddy).

1. Направьте DNS-запись (например, `status.example.com`) прямо на сервер —
   без CDN перед ним (см. модель доверия ниже).
2. Скопируйте эту папку на сервер, например в `/opt/uptimeforge-status`.
3. Сделайте общий с хабом секрет (не короче 32 байт):

   ```sh
   mkdir -p secrets
   (umask 077; openssl rand -hex 32 > secrets/status_secret)
   sudo chown 65532:65532 secrets/status_secret   # контейнер работает под uid 65532
   ```

4. Узнайте публичный адрес, с которого уходит трафик хаба (на машине хаба:
   `curl -4 https://ifconfig.me`), и запишите его в `.env`:

   ```sh
   echo "UF_STATUS_PUSH_FROM=203.0.113.10" > .env
   echo "UF_STATUS_DEFAULT=main" >> .env      # по желанию: "/" открывает /status/main
   ```

5. Запустите: `docker compose up -d`. Ретранслятор слушает только
   `127.0.0.1:8080`.
6. Перенесите `Caddyfile.example` в конфиг Caddy, замените домен и адрес
   хаба, перезагрузите Caddy.
7. Проверка: `curl https://status.example.com/healthz` отвечает `ok`.

Секрет можно передать и напрямую в `UF_STATUS_SECRET`, но файл надёжнее: он
не виден в `docker inspect`.

### Настройки (переменные окружения)

| Переменная | По умолчанию | Что делает |
|---|---|---|
| `UF_STATUS_SECRET` / `UF_STATUS_SECRET_FILE` | — (обязательно) | Общий с хабом секрет, не короче 32 байт без пробелов по краям. Одна из двух. |
| `UF_STATUS_LISTEN` | `:8080` | Адрес, на котором слушать. |
| `UF_STATUS_DATA` | `/data/status.json` | Где хранить страницы между перезапусками. |
| `UF_STATUS_STALE` | `3m` | Через сколько без обновления страница считается устаревшей. |
| `UF_STATUS_DEFAULT` | — | Куда перенаправлять `/`; пусто — `/` отдаёт 404. |
| `UF_STATUS_TRUST_PROXY` | `false` | Брать адрес клиента из `X-Forwarded-For`. |
| `UF_STATUS_TRUSTED_PROXIES` | `127.0.0.0/8, ::1` | Чьему `X-Forwarded-For` верить (CIDR или адреса через запятую). Нужен `UF_STATUS_TRUST_PROXY=true`. В `compose.yml` — шлюз его сети. |
| `UF_STATUS_PUSH_FROM` | — (откуда угодно) | Откуда принимать отправки (CIDR или адреса через запятую); остальным — 403 до чтения тела. |
| `UF_DEBUG` | — | Подробный лог. |

### Модель доверия

- **Отправки подписаны.** В каждой — время и HMAC-SHA256 от времени, метода,
  slug и тела; ретранслятор отвергает неверную подпись, время, отличающееся
  больше чем на 5 минут, и повтор (каждая отправка страницы должна быть новее
  прошлой). Без секрета страницу не изменить.
- **Держите 8080 только на loopback.** `X-Forwarded-For` учитывается только от
  доверенных прокси; compose публикует порт только на `127.0.0.1`, так что
  единственный вход — прокси на этом же сервере.
- **Укажите в `UF_STATUS_PUSH_FROM` адрес хаба** и оставьте в Caddy правило
  `remote_ip` с тем же адресом: тогда никто другой не может даже начать
  отправку и не займёт слоты и лимиты ошибок, нужные хабу. **Никогда не
  указывайте там адрес самого прокси** (или шлюз docker): через него приходят
  все посетители.
- **Отправляйте на сервер без CDN.** За CDN все запросы приходят с адресов
  CDN, и ни правило `remote_ip`, ни список адресов не отличат хаб от любого
  другого. Хаб должен ходить на имя, которое указывает прямо на этот сервер.
- Если домашний адрес хаба иногда меняется — обновляйте `.env` и Caddyfile
  (или разрешите диапазон провайдера). С пустым `UF_STATUS_PUSH_FROM` страницы
  всё равно защищены подписью, но кто угодно сможет на время задерживать или
  срывать отправки хаба.

- **Исходящий IPv6.** Если у имени ретранслятора есть AAAA-запись, а у хоста хаба IPv6, отправки могут уходить с IPv6-адреса хаба, которого нет в `UF_STATUS_PUSH_FROM` и в правиле Caddy (будет 403). Либо не публикуйте AAAA-запись для имени ретранслятора, либо добавьте IPv6 /64 хаба в `UF_STATUS_PUSH_FROM` и в правило `remote_ip` Caddy.
- **Caddy в контейнере.** Compose рассчитан на Caddy на хосте: он ходит к ретранслятору на `127.0.0.1:8080`, а ретранслятор видит прокси как шлюз своей сети (`10.250.250.1`, задан в `UF_STATUS_TRUSTED_PROXIES`). Caddy в другом контейнере приходит с другого адреса: подключите его к сети `status`, поменяйте `UF_STATUS_TRUSTED_PROXIES` на его адрес и проксируйте на `status:8080`; порт 8080 по-прежнему нельзя публиковать на публичном адресе.

### Подключение хаба

Настройка хаба — Настройки → Страницы статуса → «Публикация через ретранслятор» (`status_relay` в конфиге хаба): адрес ретранслятора (`https://status.example.com`), тот же секрет, какие страницы публиковать и интервал отправки. Подробнее: [docs/status-relay.md](../../docs/status-relay.md).

### Обновление и данные

`docker compose pull && docker compose up -d`. Страницы лежат в томе
`status-data`; если его потерять, страницы будут пустыми только до
следующей отправки хаба.
