# uptimeforge-checkbot

## По-русски

Telegram-бот проверяет прокси, ключ или сайт с нескольких точек через API
проверок хаба UptimeForge. Участник группы упоминает бота (`@бот`) в одном
сообщении с ключом или ссылкой (или отвечает на такое сообщение), выбирает точки
кнопками и получает таблицу результатов. Бот отвечает только в одной теме одной
группы; всё остальное игнорирует. Сообщения с секретами (ссылки с ключами,
секреты MTProxy) бот удаляет.

### Настройка

1. **BotFather**: `/newbot`, получите токен. Режим приватности
   (`/setprivacy`) можно оставить **включённым**: бот видит упоминания и ответы
   на свои сообщения.
2. Добавьте бота в группу **администратором** с правом **«Удалять сообщения»**
   (иначе он не сможет убирать сообщения с ключами и один раз напишет об этом).
3. **Токен хаба** с правами `checkers+hub` (точки: чекеры и сам хаб).
4. Анонимные администраторы группы **игнорируются**: Telegram присылает их
   сообщения от имени `GroupAnonymousBot`. Пишите от своего имени.
5. `TG_THREAD_ID` обязателен (больше 0): бот работает только в одной теме. `TG_CHAT_ID` и `TG_THREAD_ID` берутся из ссылки на сообщение в теме
   (`t.me/c/<chat>/<thread>/…`: chat id = `-100<chat>`).

### Запуск

```sh
cd deploy/checkbot
# команды install - от root (sudo)
cp .env.example .env            # заполните chat/thread/UF_API_URL
install -d -m 700 -o 65532 -g 65532 secrets   # the container runs as uid 65532
printf '%s' '<токен бота>' | install -m 400 -o 65532 -g 65532 /dev/stdin secrets/tg_token
printf '%s' '<токен хаба>' | install -m 400 -o 65532 -g 65532 /dev/stdin secrets/api_token
docker compose up -d --build
```

Логи (JSON, без токенов и текста сообщений): `docker compose logs -f checkbot`.

Обновление: `git pull && docker compose up -d --build`.

Переменные: `TG_BOT_TOKEN`/`TG_BOT_TOKEN_FILE`, `TG_CHAT_ID`, `TG_THREAD_ID`,
`UF_API_URL`, `UF_API_TOKEN`/`UF_API_TOKEN_FILE`, `TG_ADMIN_IDS` (необязательно),
`TZ_NAME` (по умолчанию `Europe/Moscow`), `LOG_LEVEL`.

## English

A Telegram bot that checks a proxy, key or site from several vantage points
through the UptimeForge hub's checks API. A group member mentions the bot in a
message carrying the target (or replies to one), picks points with buttons and
gets a results table. The bot answers only in one topic of one group and
ignores everything else. Messages carrying secrets (share links with keys,
MTProxy secrets) are deleted.

### Setup

1. **BotFather**: `/newbot` and keep the token. Privacy mode can stay **ON**:
   the bot sees mentions and replies to its own messages.
2. Add the bot to the group as an **admin** with **Delete messages**.
3. Create a hub API token with points `checkers+hub`.
4. Anonymous group admins are **ignored** (they post as `GroupAnonymousBot`).
5. `TG_CHAT_ID` is `-100<chat>` from a message link `t.me/c/<chat>/<thread>/...`;
   `TG_THREAD_ID` is the topic id and is required (> 0): the bot works in one topic only. Run the `install` commands as root: the container runs as uid 65532 and cannot read files owned by others.

### Run

```sh
cd deploy/checkbot
cp .env.example .env            # chat/thread/UF_API_URL
install -d -m 700 -o 65532 -g 65532 secrets   # the container runs as uid 65532
printf '%s' '<bot token>' | install -m 400 -o 65532 -g 65532 /dev/stdin secrets/tg_token
printf '%s' '<hub token>' | install -m 400 -o 65532 -g 65532 /dev/stdin secrets/api_token
docker compose up -d --build
```

Logs (JSON, no tokens or message text): `docker compose logs -f checkbot`.
Update: `git pull && docker compose up -d --build`.
