import {
  Alert, ActionIcon, Button, Group, NumberInput, PasswordInput, SegmentedControl, Select, SimpleGrid, Skeleton, Stack, Switch, TagsInput, Text, TextInput,
} from '@mantine/core';
import { IconAffiliate, IconCircleCheck, IconPlugConnected, IconPlus, IconRefresh, IconRepeat, IconShieldLock, IconTrash, IconTrendingDown } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useRef, useState } from 'react';
import { api, ApiError, useRemnawave, type AbuseRule, type HubConfig, type TrialPreview, type TrialProfile, type TrialsRule } from '../../api';
import { confirmThen } from '../../components/guards';
import { PageHeader } from '../../components/Misc';
import { compactDuration, KeyValueEditor, MASK, SaveBar, SettingsCard, useSettingsDraft } from '../../components/SettingsKit';
import { Dot } from '../../components/Status';
import { ago, num } from '../../format';
import { useCommon, useLang, useT } from '../../i18n';
import { status } from '../../theme';

const L = {
  ru: {
    title: 'Remnawave', subtitle: 'Подключение к панели по API-ключу и тревога, когда с ноды уходят пользователи',
    rw: 'Подключение', rw_desc: 'Хаб раз в 30 секунд читает из панели ноды, онлайн, трафик и нагрузку. Нужен только адрес панели и API-ключ.',
    enabled: 'Включено', rw_url: 'Адрес панели', rw_url_hint: 'Тот же, что открываете в браузере', rw_token: 'API-ключ',
    rw_token_hint: 'Remnawave → Настройки → API-токены → Создать', token_kept: 'Сохранён. Оставьте пустым, чтобы не менять',
    headers: 'Дополнительные заголовки', headers_hint: 'Если панель закрыта Cloudflare Access, basic-auth прокси или секретным заголовком',
    test: 'Проверить подключение', test_ok: 'Панель отвечает: нод {0}, на связи {1}, онлайн {2}', test_err: 'Не получилось',
    rw_ok: 'Подключено · {0}', rw_err: 'Ошибка', rw_wait: 'Ещё не опрашивалась', rw_saved_hint: 'После сохранения хаб подхватит панель в течение 30 секунд.',
    drop: 'Резкое падение онлайна', drop_desc: 'Если на ноде сидела тысяча человек, а через минуту остались единицы, нода жива, но клиенты до неё не доходят. Так выглядит блокировка ТСПУ. Тревога уходит в Telegram сразу.',
    drop_on: 'Следить за онлайном на нодах', percent: 'Падение от', percent_hint: 'Насколько онлайн должен упасть от обычного уровня',
    min_users: 'Нода от', min_users_hint: 'Меньшие ноды слишком шумные, их не трогаем', users: 'польз.',
    window: 'Обычный уровень за', window_hint: 'Медиана онлайна за это время до падения',
    how: 'Как считается: обычный уровень — медиана онлайна за окно. Тревога, если онлайн ниже порога и при этом доля ноды во всём онлайне упала так же: вечерний спад задевает все ноды и доли не меняет, а бан отнимает онлайн у одной. Плавный отток ловится за минуту. Обрыв в ноль за один опрос должен продержаться 5 минут: так выглядят моргания панели и перезапуск xray, а не бан. Если панель потеряла связь с нодой дольше 3 минут, это отдельная тревога «Нода не на связи с панелью», а не «ушли пользователи»; если на этом сервере стоит агент с тем же именем, хватит его тревоги. Пять минут после возврата ноды онлайн не оценивается: клиенты переподключаются. Отбой, когда вернулась хотя бы половина.',
    sync: 'Синхронизация с панелью', sync_desc: 'Что делать, когда ноду удалили в Remnawave.',
    prune_title: 'Ставить на паузу то, что удалили в панели?', prune_confirm: 'Включить',
    off_title: 'Отключить Remnawave?', off_confirm: 'Отключить',
    off_body: 'После сохранения хаб удалит адрес панели и API-ключ, и данные панели перестанут обновляться. Чтобы подключить снова, ключ придётся ввести заново. До сохранения это можно отменить.',
    prune: 'Ставить на паузу проверки нод, удалённых из панели',
    prune_hint: 'Проверки ноды встают на паузу с меткой node-deleted, когда нода пропадает из панели на три опроса подряд (1,5 минуты), и снимаются с паузы, если она вернётся. Нода, пересозданная с тем же именем или адресом, не считается удалённой. Пустой ответ панели или исчезновение большинства нод сразу ничего не трогают. Серверы, токены агентов и объекты из config.yaml не меняются.',
    m15: '15 мин', m30: '30 мин', h1: '1 час', h2: '2 часа', h3: '3 часа',
    need_rw: 'Сначала подключите панель.',
    af: 'Антифрод', af_desc: 'Раз в минуту хаб читает открытые подключения на всех нодах и считает, со скольких адресов одновременно сидит каждый клиент. Если адресов намного больше лимита устройств, приходит сообщение в Telegram. Блокировка — отдельный режим.',
    af_mode: 'Режим', af_off: 'Выключен', af_notify: 'Уведомлять', af_ban: 'Уведомлять и блокировать',
    af_ban_title: 'Включить автоблокировку?', af_ban_confirm: 'Включить',
    af_ban_body: 'Клиент, у которого число адресов держится выше порога блокировки, будет отключён в панели, а его подключения оборваны. Разблокировать можно на странице «Антифрод» или в панели. Перед включением посмотрите на сообщения «был бы заблокирован» за несколько дней.',
    af_window: 'Одновременно — это за', af_window_hint: 'Адреса, которые были в подключениях за это время',
    af_notify_t: 'Уведомление', af_ban_t: 'Блокировка', af_k: 'Лимит ×', af_n: 'или лимит +', af_hold: 'Держится',
    af_formula: 'Порог: больше из «лимит × {0}» и «лимит + {1}»',
    af_example: 'Лимит 1 → {0}, лимит 3 → {1}, лимит 5 → {2}',
    af_prefix: 'IPv4 считать по подсетям', af_prefix_hint: 'Мобильный CGNAT выпускает один телефон через много адресов пула рядом друг с другом',
    af_p32: 'Каждый адрес отдельно', af_p24: '/24', af_p22: '/22', af_p20: '/20 (рекомендуется)', af_p16: '/16',
    af_ban_note: 'В режиме уведомлений вместо блокировки приходит сообщение «был бы заблокирован».',
    af_cooldown: 'Повторять сообщение не чаще', af_cooldown_hint: 'Раньше — только если адресов стало вдвое больше',
    af_retention: 'Хранить адреса', af_allow_users: 'Не трогать: id пользователей', af_allow_users_hint: 'Служебные пользователи мостов и проверенные клиенты. Enter после каждого',
    af_allow_tags: 'Не трогать: теги', af_allow_tags_hint: 'Например WHITELIST',
    af_how: 'Адрес IPv6 считается по /64, адреса нод и мостов не считаются. Лимит устройств — из пользователя в панели, без него — общий из настроек подписки. Пользователь с лимитом 0 не проверяется. Пока панель не отвечает, отсчёт стоит на паузе.',
    tr: 'Повторные триалы', tr_desc: 'Раз в несколько минут хаб смотрит новые аккаунты, похожие на триал, и сверяет их устройства (HWID) с другими аккаунтами. Если триал сидит с устройства, где уже был чужой аккаунт, приходит сообщение в Telegram. Отключение — отдельный режим.',
    tr_mode: 'Режим', tr_off: 'Выключен', tr_notify: 'Уведомлять', tr_disable: 'Уведомлять и отключать',
    tr_disable_title: 'Включить автоотключение триалов?', tr_disable_confirm: 'Включить',
    tr_disable_body: 'Триал, который появился на устройстве другого аккаунта, будет отключён в панели, а его подключения оборваны. Прежний аккаунт не трогается. Включить подписку обратно можно на странице «Антифрод» → «Триалы» или в панели. Перед включением посмотрите на уведомления за несколько дней.',
    tr_profiles: 'Профили триала', tr_profiles_hint: 'Аккаунт считается триалом, если лимит устройств, трафик и срок совпадают с одним из профилей',
    tr_devices: 'Устройств', tr_traffic: 'Трафик, ГБ', tr_days: 'Дней', tr_add: 'Добавить профиль', tr_remove: 'Убрать профиль',
    tr_match: 'Сейчас подходит: {0}',
    tr_tolerance: 'Допуск по сроку', tr_tolerance_hint: 'Насколько срок аккаунта может отличаться от профиля',
    tr_recent: 'Устройство новое, если добавлено за', tr_recent_hint: 'Старше — это не повтор, а давний клиент',
    tr_interval: 'Проверять раз в', tr_ignore: 'Игнорировать устройства, если аккаунтов на них больше', tr_ignore_hint: '0 — не игнорировать. Общие устройства вроде тестовых стендов',
    tr_ignore_bad: '0 или не меньше 2',
    tr_spare: 'Не отключать, если прежний аккаунт активен и оплачен', tr_spare_hint: 'Такой случай придёт уведомлением без отключения',
    t0: 'без допуска', tr_how: 'Белый список общий с антифродом: id пользователей и теги. Сырой HWID хранится только в панели, в хабе лежит его SHA-256.',
    m2: '2 мин', m5: '5 мин', m10: '10 мин', h6: '6 часов', h12: '12 часов', h24: '24 часа', h48: '2 дня', d3: '3 дня', d7: '7 дней', d14: '14 дней',
  },
  en: {
    title: 'Remnawave', subtitle: 'Connect the panel with an API key, and get alerted when users leave a node',
    rw: 'Connection', rw_desc: 'Every 30 seconds the hub reads nodes, online users, traffic and load from the panel. All it needs is the panel URL and an API key.',
    enabled: 'Enabled', rw_url: 'Panel URL', rw_url_hint: 'The address you open in the browser', rw_token: 'API key',
    rw_token_hint: 'Remnawave → Settings → API tokens → Create', token_kept: 'Saved. Leave empty to keep it',
    headers: 'Extra headers', headers_hint: 'When the panel sits behind Cloudflare Access, a basic-auth proxy or a secret header',
    test: 'Test connection', test_ok: 'The panel answers: {0} nodes, {1} connected, {2} online', test_err: 'It did not work',
    rw_ok: 'Connected · {0}', rw_err: 'Error', rw_wait: 'Not polled yet', rw_saved_hint: 'After saving, the hub picks the panel up within 30 seconds.',
    drop: 'Sudden drop in users', drop_desc: 'When a node had a thousand users and a minute later has a handful, the node is alive but clients no longer reach it. That is how a DPI ban looks. The alert goes to Telegram at once.',
    drop_on: 'Watch users online on nodes', percent: 'Drop of at least', percent_hint: 'How far users online must fall from the usual level',
    min_users: 'Nodes from', min_users_hint: 'Smaller nodes are too noisy to judge', users: 'users',
    window: 'Usual level over', window_hint: 'The median of users online over this time before the drop',
    how: 'How it works: the usual level is the median of users online over the window. The alert fires when users are under the line and the node\x27s share of all users fell as much: the evening lowers every node and keeps the shares, a ban takes users from one. A slow drain is caught within a minute. A fall to zero in one poll must hold five minutes: that is how panel hiccups and xray restarts look, not bans. A node the panel has lost for over three minutes is its own alert, "Node lost by the panel", not "users gone"; if an agent of the same name runs on that server, its alert is enough. For five minutes after a node is back users are not judged while clients reconnect. It clears once at least half are back.',
    sync: 'Sync with the panel', sync_desc: 'What to do when a node is deleted in Remnawave.',
    prune_title: 'Pause what is deleted in the panel?', prune_confirm: 'Turn on',
    off_title: 'Disconnect Remnawave?', off_confirm: 'Disconnect',
    off_body: 'On save the hub deletes the panel URL and API key, and the panel data stops updating. To connect again you will have to enter the key again. Until you save, this can be undone.',
    prune: 'Pause the checks of nodes deleted from the panel',
    prune_hint: 'A node\'s checks are paused and tagged node-deleted once it has been missing from the panel for three polls in a row (90 seconds), and resumed if it comes back. A node recreated with the same name or address does not count as deleted. An empty answer or most nodes vanishing at once changes nothing. Servers, agent tokens and objects from config.yaml are left alone.',
    m15: '15 min', m30: '30 min', h1: '1 hour', h2: '2 hours', h3: '3 hours',
    need_rw: 'Connect the panel first.',
    af: 'Antifraud', af_desc: 'Every minute the hub reads the open connections on every node and counts how many addresses each subscriber connects from at once. When that is far over the device limit, a message goes to Telegram. Banning is a mode of its own.',
    af_mode: 'Mode', af_off: 'Off', af_notify: 'Notify', af_ban: 'Notify and ban',
    af_ban_title: 'Turn on automatic bans?', af_ban_confirm: 'Turn on',
    af_ban_body: 'A subscriber whose address count stays over the ban threshold is disabled in the panel and its connections are closed. Unban on the Antifraud page or in the panel. Before turning this on, look at a few days of "would be banned" messages.',
    af_window: '"At once" means within', af_window_hint: 'Addresses seen in the connections over this time',
    af_notify_t: 'Notify', af_ban_t: 'Ban', af_k: 'Limit ×', af_n: 'or limit +', af_hold: 'Held for',
    af_formula: 'Threshold: the larger of limit × {0} and limit + {1}',
    af_example: 'Limit 1 → {0}, limit 3 → {1}, limit 5 → {2}',
    af_prefix: 'Count IPv4 per network', af_prefix_hint: 'A mobile CGNAT sends one phone out of many pool addresses close together',
    af_p32: 'Every address', af_p24: '/24', af_p22: '/22', af_p20: '/20 (recommended)', af_p16: '/16',
    af_ban_note: 'In notify mode a "would be banned" message comes instead of the ban.',
    af_cooldown: 'Repeat a message at most every', af_cooldown_hint: 'Sooner only if the addresses doubled',
    af_retention: 'Keep addresses for', af_allow_users: 'Leave alone: user ids', af_allow_users_hint: 'Bridge service users and known subscribers. Enter after each',
    af_allow_tags: 'Leave alone: tags', af_allow_tags_hint: 'E.g. WHITELIST',
    af_how: 'IPv6 counts per /64; node and bridge addresses do not count. The device limit is the user\x27s own in the panel, else the subscription settings\x27 fallback. A user with limit 0 is not judged. While the panel does not answer, the count is paused.',
    tr: 'Repeat trials', tr_desc: 'Every few minutes the hub looks at new accounts that look like a trial and checks their devices (HWID) against other accounts. When a trial sits on a device another account already had, a message goes to Telegram. Disabling is a mode of its own.',
    tr_mode: 'Mode', tr_off: 'Off', tr_notify: 'Notify', tr_disable: 'Notify and disable',
    tr_disable_title: 'Turn on automatic trial disabling?', tr_disable_confirm: 'Turn on',
    tr_disable_body: 'A trial that shows up on a device another account already had is disabled in the panel and its connections are closed. The previous account is never touched. Turn it back on in Antifraud → Trials or in the panel. Before turning this on, look at a few days of notices.',
    tr_profiles: 'Trial profiles', tr_profiles_hint: 'An account counts as a trial when its device limit, traffic and term match one of the profiles',
    tr_devices: 'Devices', tr_traffic: 'Traffic, GB', tr_days: 'Days', tr_add: 'Add a profile', tr_remove: 'Remove the profile',
    tr_match: 'Matching now: {0}',
    tr_tolerance: 'Term tolerance', tr_tolerance_hint: 'How far a term may differ from the profile',
    tr_recent: 'A device is new if added within', tr_recent_hint: 'Older is a long-time customer, not a repeat',
    tr_interval: 'Check every', tr_ignore: 'Ignore devices with more accounts than', tr_ignore_hint: '0 turns it off. Shared devices such as test benches',
    tr_ignore_bad: '0 or at least 2',
    tr_spare: 'Do not disable when the previous account is active and paid', tr_spare_hint: 'Such a case comes as a notice without disabling',
    t0: 'no tolerance', tr_how: 'The allowlist is shared with the antifraud: user ids and tags. The raw HWID stays in the panel; the hub keeps only its SHA-256.',
    m2: '2 min', m5: '5 min', m10: '10 min', h6: '6 hours', h12: '12 hours', h24: '24 hours', h48: '2 days', d3: '3 days', d7: '7 days', d14: '14 days',
  },
};

type Rw = NonNullable<HubConfig['remnawave']>;
type Check = { nodes: number; online: number; users: number };

const WINDOWS = [['15m', 'm15'], ['30m', 'm30'], ['1h', 'h1'], ['2h', 'h2'], ['3h', 'h3']] as const;

const TRIAL_DEFAULT: TrialProfile = { devices: 2, traffic_gb: 30, days: 7 };
const sameProfile = (a: TrialProfile, b: TrialProfile) => a.devices === b.devices && a.traffic_gb === b.traffic_gb && a.days === b.days;

/** The panel counts accounts per profile of the SAVED rule, so the counts are looked up by profile value and refetched after a save. */
function useTrialPreview(saved: TrialProfile[] | undefined, enabled: boolean) {
  const key = JSON.stringify(saved ?? []);
  return useQuery({
    enabled, queryKey: ['trials', 'preview', key], retry: false, staleTime: 60_000,
    queryFn: () => api<TrialPreview[]>('GET', '/api/v1/trials/profiles/preview'),
  });
}

export default function RemnawaveSettings() {
  const t = useT(L);
  const c = useCommon();
  const { lang } = useLang();
  const s = useSettingsDraft();
  const rwq = useRemnawave();
  const { draft, update, managed, server } = s;
  const lastRw = useRef<Rw | null>(null);
  const [testing, setTesting] = useState(false);
  const [check, setCheck] = useState<{ ok: Check } | { err: string } | null>(null);
  const savedTrials = server?.config.remnawave?.trials;
  const preview = useTrialPreview(savedTrials?.profiles, !!server?.config.remnawave?.url);

  if (s.query.isError) {
    return (<><PageHeader title={t('title')} /><Alert color="red">{s.query.error.message}</Alert></>);
  }
  if (!draft) {
    return (
      <>
        <PageHeader title={t('title')} subtitle={t('subtitle')} />
        <Stack gap="lg">{[0, 1].map((i) => <Skeleton key={i} h={220} radius="lg" />)}</Stack>
      </>
    );
  }

  const rw = draft.remnawave;
  const m = managed.remnawave;
  const rwTokenSaved = server?.config.remnawave?.token === MASK;
  const setRw = (fn: (r: Rw) => void) => update((d) => { if (d.remnawave) fn(d.remnawave); });
  const rwState = rwq.data;
  const drop = rw?.drop ?? {};
  const setDrop = (patch: Partial<NonNullable<Rw['drop']>>) => setRw((r) => { r.drop = { ...(r.drop ?? {}), ...patch }; });
  const win = compactDuration(drop.window ?? '1h') || '1h';

  const test = async () => {
    if (!rw) return;
    setTesting(true);
    setCheck(null);
    try {
      const ok = await api<Check>('POST', '/api/v1/settings/remnawave/test', { url: rw.url, token: rw.token, headers: rw.headers });
      setCheck({ ok });
    } catch (e) {
      setCheck({ err: e instanceof ApiError ? e.message : String(e) });
    } finally {
      setTesting(false);
    }
  };

  return (
    <>
      <PageHeader title={t('title')} subtitle={t('subtitle')} />
      <Stack gap="lg">
        <SettingsCard
          icon={IconAffiliate}
          title={t('rw')}
          description={t('rw_desc')}
          managed={m}
          right={
            <Switch
              label={t('enabled')}
              checked={!!rw}
              disabled={m}
              onChange={(e) => {
                const on = e.currentTarget.checked;
                const apply = () => update((d) => {
                  if (on) d.remnawave = lastRw.current ?? { url: '', token: '' };
                  else { lastRw.current = d.remnawave ?? null; d.remnawave = null; }
                });
                if (!on && server?.config.remnawave) {
                  confirmThen({ title: t('off_title'), body: t('off_body'), confirm: t('off_confirm'), cancel: c('cancel'), onConfirm: apply });
                } else apply();
              }}
            />
          }
        >
          {server?.config.remnawave && rwState?.configured && (
            <Group gap={8} wrap="nowrap" align="flex-start">
              <Dot color={rwState.error ? status.down : rwState.fetched ? status.ok : status.unknown} pulse={!rwState.error && !!rwState.fetched} />
              <Text size="sm" style={{ marginTop: -4, wordBreak: 'break-word' }}>
                {rwState.error ? (<><b>{t('rw_err')}:</b> {rwState.error}</>) : rwState.fetched ? t('rw_ok', ago(rwState.fetched, lang)) : t('rw_wait')}
              </Text>
            </Group>
          )}
          {rw && (
            <>
              <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
                <TextInput
                  label={t('rw_url')}
                  description={t('rw_url_hint')}
                  placeholder="https://panel.example.com"
                  value={rw.url}
                  disabled={m}
                  onChange={(e) => { const v = e.currentTarget.value.trim(); setRw((r) => { r.url = v; }); }}
                  styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 13 } }}
                />
                <PasswordInput
                  label={t('rw_token')}
                  description={t('rw_token_hint')}
                  placeholder={rw.token === MASK ? t('token_kept') : 'eyJhbGciOi…'}
                  value={rw.token === MASK ? '' : rw.token}
                  disabled={m}
                  onChange={(e) => { const v = e.currentTarget.value.trim(); setRw((r) => { r.token = v || (rwTokenSaved ? MASK : ''); }); }}
                  autoComplete="off"
                  styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 13 } }}
                />
              </SimpleGrid>
              <KeyValueEditor
                label={t('headers')}
                description={t('headers_hint')}
                value={rw.headers}
                disabled={m}
                onChange={(h) => setRw((r) => { r.headers = Object.keys(h).length ? h : undefined; })}
              />
              <Group gap="sm" wrap="wrap">
                <Button variant="light" leftSection={<IconPlugConnected size={16} />} loading={testing} disabled={!rw.url || (!rw.token && !rwTokenSaved)} onClick={test}>
                  {t('test')}
                </Button>
                {check && 'ok' in check && (
                  <Group gap={6} wrap="nowrap" c="teal">
                    <IconCircleCheck size={16} />
                    <Text size="sm">{t('test_ok', check.ok.nodes, check.ok.online, num(check.ok.users))}</Text>
                  </Group>
                )}
                {check && 'err' in check && <Text size="sm" c="red"><b>{t('test_err')}:</b> {check.err}</Text>}
              </Group>
              {s.dirty && JSON.stringify(rw) !== JSON.stringify(server?.config.remnawave ?? null) && (
                <Text size="xs" c="dimmed">{t('rw_saved_hint')}</Text>
              )}
            </>
          )}
        </SettingsCard>

        <SettingsCard icon={IconTrendingDown} title={t('drop')} description={t('drop_desc')} managed={m}>
          {!rw ? <Text size="sm" c="dimmed">{t('need_rw')}</Text> : (
            <>
              <Switch label={t('drop_on')} checked={!drop.off} disabled={m} onChange={(e) => setDrop({ off: !e.currentTarget.checked })} />
              <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
                <NumberInput
                  label={t('percent')} description={t('percent_hint')} value={drop.percent ?? 80} min={10} max={100} step={5} suffix="%"
                  disabled={m || drop.off} onChange={(v) => typeof v === 'number' && setDrop({ percent: v })}
                />
                <NumberInput
                  label={t('min_users')} description={t('min_users_hint')} value={drop.min_users ?? 30} min={1} step={10}
                  suffix={` ${t('users')}`} disabled={m || drop.off} onChange={(v) => typeof v === 'number' && setDrop({ min_users: v })}
                />
                <Select
                  label={t('window')} description={t('window_hint')} value={win} allowDeselect={false} disabled={m || drop.off}
                  data={WINDOWS.map(([v, k]): { value: string; label: string } => ({ value: v, label: t(k) })).concat(WINDOWS.some(([v]) => v === win) ? [] : [{ value: win, label: win }])}
                  onChange={(v) => v && setDrop({ window: v })}
                />
              </SimpleGrid>
              <Text size="xs" c="dimmed">{t('how')}</Text>
            </>
          )}
        </SettingsCard>

        <SettingsCard icon={IconShieldLock} title={t('af')} description={t('af_desc')} managed={m}>
          {!rw ? <Text size="sm" c="dimmed">{t('need_rw')}</Text> : (() => {
            const af = rw.abuse ?? {};
            const mode = af.mode ?? 'notify';
            const setAf = (fn: (a: AbuseRule) => void) => setRw((r) => { const a = { ...(r.abuse ?? {}) }; fn(a); r.abuse = a; });
            const nt = { k: af.notify?.k ?? 3, n: af.notify?.n ?? 5, hold: compactDuration(af.notify?.hold ?? '15m') || '15m' };
            const bt = { k: af.ban?.k ?? 5, n: af.ban?.n ?? 10, hold: compactDuration(af.ban?.hold ?? '30m') || '30m' };
            const at = (th: { k: number; n: number }, limit: number) => Math.max(limit * th.k, limit + th.n);
            const dur = (opts: readonly (readonly [string, string])[], cur: string) =>
              opts.map(([v, k]): { value: string; label: string } => ({ value: v, label: t(k as 'm5') })).concat(opts.some(([v]) => v === cur) ? [] : [{ value: cur, label: cur }]);
            const threshold = (key: 'notify' | 'ban', th: { k: number; n: number; hold: string }) => (
              <Stack gap={6}>
                <Text size="sm" fw={600}>{t(key === 'notify' ? 'af_notify_t' : 'af_ban_t')}</Text>
                <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
                  <NumberInput label={t('af_k')} value={th.k} min={2} max={50} disabled={m || mode === 'off'}
                    onChange={(v) => typeof v === 'number' && setAf((a) => { a[key] = { ...(a[key] ?? {}), k: v }; })} />
                  <NumberInput label={t('af_n')} value={th.n} min={0} max={500} disabled={m || mode === 'off'}
                    onChange={(v) => typeof v === 'number' && setAf((a) => { a[key] = { ...(a[key] ?? {}), n: v }; })} />
                  <Select label={t('af_hold')} value={th.hold} allowDeselect={false} disabled={m || mode === 'off'}
                    data={dur([['5m', 'm5'], ['10m', 'm10'], ['15m', 'm15'], ['30m', 'm30'], ['1h', 'h1'], ['2h', 'h2']], th.hold)}
                    onChange={(v) => v && setAf((a) => { a[key] = { ...(a[key] ?? {}), hold: v }; })} />
                </SimpleGrid>
                <Text size="xs" c="dimmed">{t('af_formula', th.k, th.n)} · {t('af_example', at(th, 1), at(th, 3), at(th, 5))}</Text>
              </Stack>
            );
            const win = compactDuration(af.window ?? '5m') || '5m';
            const cool = compactDuration(af.cooldown ?? '24h') || '24h';
            const keep = compactDuration(af.retention ?? '72h') || '72h';
            return (
              <>
                <SegmentedControl
                  value={mode} disabled={m} style={{ alignSelf: 'flex-start' }} maw="100%"
                  data={[{ value: 'off', label: t('af_off') }, { value: 'notify', label: t('af_notify') }, { value: 'ban', label: t('af_ban') }]}
                  onChange={(v) => {
                    const apply = () => setAf((a) => { a.mode = v as AbuseRule['mode']; });
                    if (v === 'ban') confirmThen({ title: t('af_ban_title'), body: t('af_ban_body'), confirm: t('af_ban_confirm'), cancel: c('cancel'), onConfirm: apply });
                    else apply();
                  }}
                />
                <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
                  <Select label={t('af_window')} description={t('af_window_hint')} value={win} allowDeselect={false} disabled={m || mode === 'off'}
                    data={dur([['2m', 'm2'], ['5m', 'm5'], ['10m', 'm10'], ['15m', 'm15'], ['30m', 'm30']], win)}
                    onChange={(v) => v && setAf((a) => { a.window = v; })} />
                  <Select label={t('af_prefix')} description={t('af_prefix_hint')} value={String(af.ipv4_prefix ?? 20)} allowDeselect={false} disabled={m || mode === 'off'}
                    data={[32, 24, 22, 20, 16].map((p) => ({ value: String(p), label: t(`af_p${p}` as 'af_p20') }))}
                    onChange={(v) => v && setAf((a) => { a.ipv4_prefix = Number(v) === 20 ? undefined : Number(v); })} />
                </SimpleGrid>
                {threshold('notify', nt)}
                {threshold('ban', bt)}
                {mode !== 'ban' && <Text size="xs" c="dimmed">{t('af_ban_note')}</Text>}
                <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
                  <Select label={t('af_cooldown')} description={t('af_cooldown_hint')} value={cool} allowDeselect={false} disabled={m || mode === 'off'}
                    data={dur([['6h', 'h6'], ['12h', 'h12'], ['24h', 'h24'], ['48h', 'h48']], cool)} onChange={(v) => v && setAf((a) => { a.cooldown = v; })} />
                  <Select label={t('af_retention')} value={keep} allowDeselect={false} disabled={m || mode === 'off'}
                    data={dur([['24h', 'h24'], ['72h', 'd3'], ['168h', 'd7'], ['336h', 'd14']], keep)} onChange={(v) => v && setAf((a) => { a.retention = v; })} />
                </SimpleGrid>
                <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
                  <TagsInput label={t('af_allow_users')} description={t('af_allow_users_hint')} disabled={m}
                    value={(af.allow_users ?? []).map(String)}
                    onChange={(v) => setAf((a) => { const ids = v.map((x) => Number(x.trim())).filter((x) => Number.isInteger(x) && x > 0); a.allow_users = ids.length ? [...new Set(ids)] : undefined; })} />
                  <TagsInput label={t('af_allow_tags')} description={t('af_allow_tags_hint')} disabled={m}
                    value={af.allow_tags ?? []} onChange={(v) => setAf((a) => { a.allow_tags = v.length ? v : undefined; })} />
                </SimpleGrid>
                <Text size="xs" c="dimmed">{t('af_how')}</Text>
              </>
            );
          })()}
        </SettingsCard>

        <SettingsCard icon={IconRepeat} title={t('tr')} description={t('tr_desc')} managed={m}>
          {!rw ? <Text size="sm" c="dimmed">{t('need_rw')}</Text> : (() => {
            const tr: TrialsRule = rw.trials ?? {};
            const mode = tr.mode ?? 'notify';
            const off = m || mode === 'off';
            const profiles = tr.profiles?.length ? tr.profiles : [TRIAL_DEFAULT];
            const setTr = (fn: (a: TrialsRule) => void) => setRw((r) => { const a = { ...(r.trials ?? {}) }; fn(a); r.trials = a; });
            const setProfile = (i: number, patch: Partial<TrialProfile>) => setTr((a) => { a.profiles = profiles.map((p, j) => (j === i ? { ...p, ...patch } : p)); });
            const dur = (opts: readonly (readonly [string, string])[], cur: string) =>
              opts.map(([v, k]): { value: string; label: string } => ({ value: v, label: t(k as 'm5') })).concat(opts.some(([v]) => v === cur) ? [] : [{ value: cur, label: cur }]);
            const tol = compactDuration(tr.tolerance ?? '24h') || '24h';
            const recent = compactDuration(tr.recent ?? '24h') || '24h';
            const every = compactDuration(tr.interval ?? '5m') || '5m';
            const count = (p: TrialProfile) => {
              const hit = preview.data?.find((x) => sameProfile(x.profile, p));
              return hit && !preview.isError ? String(hit.users) : '—';
            };
            return (
              <>
                <SegmentedControl
                  value={mode} disabled={m} style={{ alignSelf: 'flex-start' }} maw="100%"
                  data={[{ value: 'off', label: t('tr_off') }, { value: 'notify', label: t('tr_notify') }, { value: 'disable', label: t('tr_disable') }]}
                  onChange={(v) => {
                    const apply = () => setTr((a) => { a.mode = v as TrialsRule['mode']; });
                    if (v === 'disable') confirmThen({ title: t('tr_disable_title'), body: t('tr_disable_body'), confirm: t('tr_disable_confirm'), cancel: c('cancel'), onConfirm: apply });
                    else apply();
                  }}
                />
                <Stack gap={6}>
                  <Text size="sm" fw={600}>{t('tr_profiles')}</Text>
                  <Text size="xs" c="dimmed">{t('tr_profiles_hint')}</Text>
                  {profiles.map((p, i) => (
                    <Stack key={i} gap={2}>
                      <Group gap="sm" wrap="nowrap" align="flex-end">
                        <SimpleGrid cols={3} spacing="md" style={{ flex: 1 }}>
                          <NumberInput label={i === 0 ? t('tr_devices') : undefined} aria-label={t('tr_devices')} value={p.devices} min={1} max={100} allowDecimal={false} disabled={off}
                            onChange={(v) => typeof v === 'number' && setProfile(i, { devices: v })} />
                          <NumberInput label={i === 0 ? t('tr_traffic') : undefined} aria-label={t('tr_traffic')} value={p.traffic_gb} min={0} allowDecimal={false} disabled={off}
                            onChange={(v) => typeof v === 'number' && setProfile(i, { traffic_gb: v })} />
                          <NumberInput label={i === 0 ? t('tr_days') : undefined} aria-label={t('tr_days')} value={p.days} min={1} max={365} allowDecimal={false} disabled={off}
                            onChange={(v) => typeof v === 'number' && setProfile(i, { days: v })} />
                        </SimpleGrid>
                        <ActionIcon variant="subtle" color="red" size="lg" aria-label={t('tr_remove')} title={t('tr_remove')} disabled={off || profiles.length <= 1}
                          onClick={() => setTr((a) => { a.profiles = profiles.filter((_, j) => j !== i); })}>
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Group>
                      <Text size="xs" c="dimmed">{t('tr_match', count(p))}</Text>
                    </Stack>
                  ))}
                  <Button variant="light" size="xs" style={{ alignSelf: 'flex-start' }} leftSection={<IconPlus size={14} />} disabled={off}
                    onClick={() => setTr((a) => { a.profiles = [...profiles, { ...TRIAL_DEFAULT }]; })}>{t('tr_add')}</Button>
                </Stack>
                <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
                  <Select label={t('tr_tolerance')} description={t('tr_tolerance_hint')} value={tol} allowDeselect={false} disabled={off}
                    data={dur([['0s', 't0'], ['1h', 'h1'], ['6h', 'h6'], ['12h', 'h12'], ['24h', 'h24'], ['48h', 'h48'], ['72h', 'd3']], tol)}
                    onChange={(v) => v && setTr((a) => { a.tolerance = v; })} />
                  <Select label={t('tr_recent')} description={t('tr_recent_hint')} value={recent} allowDeselect={false} disabled={off}
                    data={dur([['1h', 'h1'], ['6h', 'h6'], ['12h', 'h12'], ['24h', 'h24'], ['48h', 'h48'], ['72h', 'd3'], ['168h', 'd7'], ['336h', 'd14']], recent)}
                    onChange={(v) => v && setTr((a) => { a.recent = v; })} />
                  <Select label={t('tr_interval')} value={every} allowDeselect={false} disabled={off}
                    data={dur([['2m', 'm2'], ['5m', 'm5'], ['10m', 'm10'], ['15m', 'm15'], ['30m', 'm30'], ['1h', 'h1']], every)}
                    onChange={(v) => v && setTr((a) => { a.interval = v; })} />
                </SimpleGrid>
                <NumberInput label={t('tr_ignore')} description={t('tr_ignore_hint')} value={tr.ignore_over ?? 0} min={0} allowDecimal={false} disabled={off} maw={260} error={tr.ignore_over === 1 ? t('tr_ignore_bad') : undefined}
                  onChange={(v) => typeof v === 'number' && setTr((a) => { a.ignore_over = v; })} />
                <Switch label={t('tr_spare')} description={t('tr_spare_hint')} checked={tr.spare_paid !== false} disabled={off}
                  onChange={(e) => { const on = e.currentTarget.checked; setTr((a) => { a.spare_paid = on ? undefined : false; }); }} />
                <Text size="xs" c="dimmed">{t('tr_how')}</Text>
              </>
            );
          })()}
        </SettingsCard>

        <SettingsCard icon={IconRefresh} title={t('sync')} description={t('sync_desc')} managed={m}>
          {!rw ? <Text size="sm" c="dimmed">{t('need_rw')}</Text> : (
            <Switch label={t('prune')} description={t('prune_hint')} checked={!!rw.prune} disabled={m}
              onChange={(e) => {
                const on = e.currentTarget.checked;
                const apply = () => setRw((r) => { r.prune = on || undefined; });
                // Pruning deletes servers and checks with their history: switching it on deserves a second look.
                if (on) confirmThen({ title: t('prune_title'), body: t('prune_hint'), confirm: t('prune_confirm'), cancel: c('cancel'), onConfirm: apply });
                else apply();
              }} />
          )}
        </SettingsCard>

        <SaveBar dirty={s.dirty} saving={s.saving} onSave={s.save} onReset={s.reset} />
      </Stack>
    </>
  );
}
