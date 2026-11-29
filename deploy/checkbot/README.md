# uptimeforge-checkbot

## По-русски

Telegram-бот проверяет прокси, ключ, сайт или хост с нескольких точек через API
проверок хаба UptimeForge. Участник группы упоминает бота (`@бот`) в одном
сообщении с ключом или ссылкой (или отвечает на такое сообщение), выбирает точки
кнопками и получает таблицу результатов. В группе бот отвечает только в одной
теме; всё остальное в группах игнорирует. Сообщения с секретами (ссылки с
ключами, секреты MTProxy) бот удаляет; если удалить не вышло (нет права,
сообщение старше 48 часов), карточка предупреждает, что ключ остался виден.

В группе через минуту после готового результата бот удаляет карточку и
сообщение-запрос; справка и ошибки тоже удаляются через минуту вместе с
сообщением, на которое отвечали. Таймеры в памяти: после рестарта бота
то, что не успело удалиться, остаётся.

**Личка.** Участник группы (`getChatMember` в `TG_CHAT_ID`: создатель, админ,
участник, ограниченный с `is_member`; ответ кэшируется на 5 минут; админы из
`TG_ADMIN_IDS` — без проверки) может писать боту в личку: любое сообщение с
ключом или ссылкой — запрос, без упоминания; `/start` и всё прочее — справка.
В личке ничего не удаляется. Остальным бот отвечает «🔒 Бот доступен только
участникам чата» (раз в 5 минут, не на каждое сообщение). Telegram, не
знающий пользователя в группе («user not found»), — тоже «не участник».
Перед каждой проверкой из лички участие проверяется снова (с тем же кэшем):
вышедшему из группы карточка закрывается.

**Хосты.** IP или домен без схемы (`1.2.3.4`, `example.com`, `1.2.3.4:8443`)
проверяются как хост: ICMP, TCP 22/80/443, TLS-рукопожатие на 443 и порт из
сообщения, если он другой. Это 5–6 прогонов на один запрос, по два за раз:
поднимите токену хаба `per_hour` (по умолчанию 60 — это ~10 проверок хоста в
час) и `concurrent` (≥ 2 на одновременную проверку хоста). Если в хабе
`public_api.point_runs: 1`, поставьте `HOST_PARALLEL=1`: проверки пойдут по одной.

**Inline-режим.** `@бот <ключ>` в любом чате: участник группы видит одну
карточку «что будет проверено» (без ключа: только протокол и host:port, у
сайта — хост и путь без логина и токенов). Выбор карточки отправляет короткое
сообщение `🔎 @бот проверка VLESS · host:443 · #Ab12Cd34`; бот принимает его
только в своей теме группы или в личке, берёт ключ из памяти (ссылка живёт
10 минут и только для того, кто её получил; у каждого не больше 5 живых
ссылок) и показывает выбор точек. Ключ в
чат не попадает, удалять нечего. Не-участникам — пустой ответ с кнопкой
«🔒 Только для участников чата». Telegram обрезает inline-запрос до 256
символов: ключ, который упирается в этот предел (без `#имени` после него),
бот не берёт и просит прислать его в личку.

### Настройка

0. **Inline-режим** (по желанию): в BotFather `/setinline` → выберите бота →
   плейсхолдер, например `ключ, прокси, сайт или IP`. `/setinlinefeedback`
   не нужен.

1. **BotFather**: `/newbot`, получите токен. Режим приватности
   (`/setprivacy`) можно оставить **включённым**: бот видит упоминания и ответы
   на свои сообщения.
2. **Webhook**: бот получает обновления через `getUpdates`. Если на токене
   стоит webhook (токен раньше работал у другого сервиса), Telegram отвечает
   409 и бот ничего не видит. Снимите его один раз:
   `curl -s "https://api.telegram.org/bot<токен>/deleteWebhook"`.
3. Добавьте бота в группу **администратором** с правом **«Удалять сообщения»**
   (иначе он не сможет убирать сообщения с ключами и один раз напишет об этом).
4. **Токен хаба** с правами `checkers+hub` (точки: чекеры и сам хаб).
5. Анонимные администраторы группы **игнорируются**: Telegram присылает их
   сообщения от имени `GroupAnonymousBot`. Пишите от своего имени.
6. `TG_THREAD_ID` обязателен (больше 0): бот работает только в одной теме.
   `TG_CHAT_ID` и `TG_THREAD_ID` берутся из ссылки на сообщение в теме
   (`t.me/c/<chat>/<thread>/…`: chat id = `-100<chat>`).
7. **Адрес хаба** (`UF_API_URL`): контейнер бота ходит к хабу по сети, а не
   через `localhost` (внутри контейнера это он сам). Укажите LAN-адрес хоста
   и порт, на котором хаб слушает (сеть хоста или проброс порта), например
   `UF_API_URL=http://10.2.0.7:8091`.

### Токены: вне git-checkout

Файлы с токенами лежат **вне** каталога репозитория: сборка образа берёт
корень репозитория как контекст, и всё, что лежит внутри, попадает в сборку.
По умолчанию compose читает их из `/opt/uptimeforge-checkbot/secrets`; другой
каталог задаёт переменная `CHECKBOT_SECRETS` (в shell или в `.env`).
Контейнер работает как uid 65532 без capabilities, поэтому файлы принадлежат
65532 (0400) в каталоге 0700. Команды `install` выполняйте от root:

```sh
install -d -m 700 -o 65532 -g 65532 /opt/uptimeforge-checkbot/secrets
printf '%s' '<токен бота>' | install -m 400 -o 65532 -g 65532 /dev/stdin /opt/uptimeforge-checkbot/secrets/tg_token
printf '%s' '<токен хаба>' | install -m 400 -o 65532 -g 65532 /dev/stdin /opt/uptimeforge-checkbot/secrets/api_token
```

### Запуск

```sh
cd deploy/checkbot
cp .env.example .env            # заполните chat/thread/UF_API_URL (токенов там нет)
docker compose up -d --build
```

Логи (JSON, без токенов и текста сообщений): `docker compose logs -f checkbot`.

Обновление: `git pull && docker compose up -d --build`.

Переменные: `TG_BOT_TOKEN`/`TG_BOT_TOKEN_FILE`, `TG_CHAT_ID`, `TG_THREAD_ID`,
`UF_API_URL`, `UF_API_TOKEN`/`UF_API_TOKEN_FILE`, `TG_ADMIN_IDS` (необязательно),
`TZ_NAME` (по умолчанию `Europe/Moscow`), `HUB_LABEL` (имя точки хаба,
по умолчанию `🏠 Хаб`), `HOST_PARALLEL` (1 или 2, по умолчанию 2), `LOG_LEVEL`; для compose —
`CHECKBOT_SECRETS`.

## English

A Telegram bot that checks a proxy, key, site or host from several vantage
points through the UptimeForge hub's checks API. A group member mentions the
bot in a message carrying the target (or replies to one), picks points with
buttons and gets a results table. In groups the bot answers only in one topic
and ignores everything else. Messages carrying secrets (share links with keys,
MTProxy secrets) are deleted; when that fails (no right, a message older than
48 hours) the card warns that the key stayed visible.

In the group, a minute after a result is final the bot deletes the card and
the request; help and error replies go after a minute too, with the message
they answered. The timers live in memory: a restart leaves what was due.

**Private chats.** A member of the group (`getChatMember` in `TG_CHAT_ID`:
creator, admin, member, or restricted with `is_member`; cached for 5 minutes;
`TG_ADMIN_IDS` without the call) may write to the bot directly: any message
with a target is a request, no mention needed; `/start` and anything else get
the help card. Nothing is deleted there. Everyone else gets "🔒 Бот доступен
только участникам чата" (once per 5 minutes, not on every message). A user
Telegram does not know in the group ("user not found") is not a member
either. Each check from a private chat asks again (same cache): someone who
left the group gets the card closed.

**Hosts.** An IP or a domain without a scheme (`1.2.3.4`, `example.com`,
`1.2.3.4:8443`) is checked as a host: ICMP, TCP 22/80/443, a TLS handshake on
443 and the message's port if it is another one. That is 5–6 runs per request,
two at a time: raise the hub token's `per_hour` (60 by default, about ten host
checks an hour) and `concurrent` (≥ 2 per host check at once). With the
hub's `public_api.point_runs: 1`, set `HOST_PARALLEL=1`: the checks go one by one.

**Inline mode.** `@bot <key>` in any chat: a group member sees one result
saying what will be checked (never the key: the protocol and host:port, for a
site its host and path without logins or tokens). Choosing it posts a short
message `🔎 @bot проверка VLESS · host:443 · #Ab12Cd34`; the bot acts on it
only in its topic or in the person's private chat, takes the key from memory
(a reference lives 10 minutes and only for whoever got it; at most 5 live
references per person) and shows the
point picker. The key never reaches the chat, so there is nothing to delete.
Non-members get no results and a "🔒 Только для участников чата" button.
Telegram cuts inline queries at 256 characters: a key that runs into that
limit (no `#remark` after it) is not
taken, and the result asks to send it in a private chat instead.

### Setup

0. **Inline mode** (optional): BotFather `/setinline` → pick the bot → a
   placeholder such as `ключ, прокси, сайт или IP`. `/setinlinefeedback` is
   not needed.

1. **BotFather**: `/newbot` and keep the token. Privacy mode can stay **ON**:
   the bot sees mentions and replies to its own messages.
2. **Webhook**: the bot long-polls `getUpdates`. A webhook left on the token
   makes Telegram answer 409 and the bot sees nothing; remove it once with
   `curl -s "https://api.telegram.org/bot<token>/deleteWebhook"`.
3. Add the bot to the group as an **admin** with **Delete messages**.
4. Create a hub API token with points `checkers+hub`.
5. Anonymous group admins are **ignored** (they post as `GroupAnonymousBot`).
6. `TG_CHAT_ID` is `-100<chat>` from a message link `t.me/c/<chat>/<thread>/...`;
   `TG_THREAD_ID` is the topic id and is required (> 0): the bot works in one
   topic only.
7. **Hub address** (`UF_API_URL`): the container reaches the hub over the
   network, not via `localhost` (that is the container itself). Use the
   host's LAN address and the port the hub listens on (host network or a
   port mapping), e.g. `UF_API_URL=http://10.2.0.7:8091`.

### Tokens: outside the git checkout

The token files live **outside** the repository: the image is built with the
repository root as its context, and anything inside it enters the build.
Compose reads them from `/opt/uptimeforge-checkbot/secrets` by default, or
from the directory `CHECKBOT_SECRETS` names. The container runs as uid 65532
with all capabilities dropped, so the files are owned by 65532 (0400) in a
0700 directory. Run as root:

```sh
install -d -m 700 -o 65532 -g 65532 /opt/uptimeforge-checkbot/secrets
printf '%s' '<bot token>' | install -m 400 -o 65532 -g 65532 /dev/stdin /opt/uptimeforge-checkbot/secrets/tg_token
printf '%s' '<hub token>' | install -m 400 -o 65532 -g 65532 /dev/stdin /opt/uptimeforge-checkbot/secrets/api_token
```

### Run

```sh
cd deploy/checkbot
cp .env.example .env            # chat/thread/UF_API_URL (no tokens in it)
docker compose up -d --build
```

Logs (JSON, no tokens or message text): `docker compose logs -f checkbot`.
Update: `git pull && docker compose up -d --build`.
