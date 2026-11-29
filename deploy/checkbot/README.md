# uptimeforge-checkbot

## По-русски

Telegram-бот проверяет прокси, ключ или сайт с нескольких точек через API
проверок хаба UptimeForge. Участник группы упоминает бота (`@бот`) в одном
сообщении с ключом или ссылкой (или отвечает на такое сообщение), выбирает точки
кнопками и получает таблицу результатов. Бот отвечает только в одной теме одной
группы; всё остальное игнорирует. Сообщения с секретами (ссылки с ключами,
секреты MTProxy) бот удаляет; если удалить не вышло (нет права, сообщение
старше 48 часов), карточка предупреждает, что ключ остался виден.

### Настройка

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
по умолчанию `🏠 Хаб`), `LOG_LEVEL`; для compose —
`CHECKBOT_SECRETS`.

## English

A Telegram bot that checks a proxy, key or site from several vantage points
through the UptimeForge hub's checks API. A group member mentions the bot in a
message carrying the target (or replies to one), picks points with buttons and
gets a results table. The bot answers only in one topic of one group and
ignores everything else. Messages carrying secrets (share links with keys,
MTProxy secrets) are deleted; when that fails (no right, a message older than
48 hours) the card warns that the key stayed visible.

### Setup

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
