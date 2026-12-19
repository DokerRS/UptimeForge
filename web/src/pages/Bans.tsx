import {
  Accordion, Alert, Badge, Button, Card, Checkbox, Drawer, Group, Menu, Modal, MultiSelect, NumberInput, ScrollArea, SegmentedControl,
  Select, Skeleton, Stack, Switch, Table, TagsInput, Text, Textarea, TextInput, Tooltip, ActionIcon,
} from '@mantine/core';
import {
  IconDots, IconHistory, IconPencil, IconPlayerPause, IconPlayerPlay, IconPlus, IconRefresh, IconSettings, IconShieldOff, IconTrash,
} from '@tabler/icons-react';
import { useMemo, useState } from 'react';
import {
  api, queryClient, useBanHistory, useBans, useIsAdmin, useProbes,
  type BanPoint, type BanRow, type BanSettings, type BanState, type BanTarget, type BanVerdict,
} from '../api';
import { confirmThen } from '../components/guards';
import { Empty } from '../components/Cards';
import { notifyError, notifyOk, PageHeader, QueryError } from '../components/Misc';
import { ago, clock } from '../format';
import { useCommon, useLang, useT } from '../i18n';

const L = {
  ru: {
    title: 'ТСПУ / баны IP', subtitle: 'Адреса, которые ТСПУ может банить: полный обмен (SSH-рукопожатие, TLS и данные за 16 КБ) с выбранных точек по расписанию',
    add: 'Добавить адреса', run_all: 'Проверить все', settings: 'Настройки', paused: 'Плановые проверки на паузе',
    search: 'Поиск: адрес, метка, тег', all: 'Все',
    v_open: 'Доступен', v_banned: 'Забанен', v_partial: 'Частично', v_down: 'Сервер лежит', v_unknown: 'Нет данных',
    s_open: 'проходит', s_blackhole: 'нет TCP: бан IP', s_refused: 'порт закрыт (RST)', s_dpi: 'TCP есть, рукопожатие режется (DPI)',
    s_freeze: 'данные замерли (заморозка)', s_error: 'ошибка', s_unsupported: 'агент без reach, обновите', s_unknown: 'нет ответа (точка офлайн)',
    sh_open: 'OK', sh_blackhole: 'SYN', sh_refused: 'RST', sh_dpi: 'DPI', sh_freeze: '16К', sh_error: 'ERR', sh_unsupported: 'old', sh_unknown: '—',
    address: 'Адрес', verdict: 'Вердикт', points: 'Точки', last: 'Проверка', next: 'следующая {0}', running: 'идёт проверка…', off: 'выключен',
    control: 'контроль', since: 'с {0}', bytes: '{0} Б', attempt: 'попытка {0}', stage: 'этап: {0}',
    empty: 'Адресов нет', empty_hint: 'Добавьте адреса, которые могли попасть под бан: по одному в строке, можно host:port или подсеть до /24.',
    run: 'Проверить сейчас', edit: 'Изменить', history: 'История', del: 'Удалить', enable: 'Включить', disable: 'Выключить',
    selected: 'Выбрано: {0}', started: 'Запущено проверок: {0}', added: 'Добавлено: {0}', added_none: 'Все эти адреса уже есть',
    del_title: 'Удалить адреса?', del_body: 'Будет удалено {0} адр. вместе с историей.',
    // form
    f_add: 'Новые адреса', f_edit: 'Адрес', f_addresses: 'Адреса', f_addresses_hint: 'По одному в строке: 1.2.3.4, 1.2.3.4:443, host.example, 10.0.0.0/28 (до /24). После # идёт комментарий.',
    f_address: 'Адрес или хост', f_port: 'Порт', f_label: 'Метка', f_label_hint: 'Например имя ноды', f_note: 'Заметка', f_tags: 'Теги',
    f_mode: 'Чем проверять', m_ssh: 'SSH: обмен ключами', m_tls: 'TLS + данные', m_http: 'HTTP без TLS', m_banner: 'Баннер / свой запрос', m_connect: 'Только TCP',
    m_hint_ssh: 'Полный обмен ключами SSH до запроса пароля: простой nc -z проходит и под баном, а это нет.',
    m_hint_tls: 'TLS-рукопожатие с отпечатком браузера и GET, читаем до порога байт: ловит заморозку после ~16 КБ.',
    m_hint_http: 'GET по голому HTTP, читаем до порога байт.', m_hint_banner: 'Ждём первые байты сервера (или ответ на свою строку).',
    m_hint_connect: 'Только TCP-рукопожатие: ловит бан IP, но не DPI.',
    f_sni: 'SNI', f_sni_hint: 'Пусто: без SNI (как ipsni)', f_hello: 'Отпечаток ClientHello', f_path: 'Путь', f_min: 'Прочитать байт', f_min_hint: 'Больше 16384, чтобы поймать заморозку',
    f_stall: 'Застой, мс', f_stall_hint: 'Тишина дольше: «замерло»', f_hostkey: 'Отпечаток ключа хоста', f_hostkey_hint: 'SHA256:…; несовпадение считается ошибкой (подмена)',
    f_send: 'Отправить строку', f_timeout: 'Таймаут попытки', f_probes: 'Точки замера', f_probes_hint: 'Пусто: точки из настроек раздела, а если и там пусто, все серверы',
    f_control: 'Контрольные точки', f_control_hint: 'Необязательно. Зарубежные: если и они не достучались, лежит сервер, а не бан. Без них непрошедший замер — бан. Точка из обоих списков замеряет',
    f_cmode: 'Что делают контрольные точки', f_cmode_hint: 'Лёгкая проверка не требует открывать им фаервол на замеряемом порту: бан ТСПУ закрывает весь адрес',
    cm_same: 'то же, что замер', cm_ping: 'ping', cm_tcp: 'TCP на порт', f_cport: 'Порт для контроля', f_cport_hint: 'Ответ RST тоже значит «сервер жив». Пусто — тот же порт',
    f_sched: 'Расписание', sched_every: 'Интервал', sched_at: 'Раз в сутки', f_every: 'Каждые', f_at: 'Во сколько (время хаба)',
    f_attempts: 'Попыток на точку', f_attempts_hint: 'Точка «не проходит», только если не прошли все попытки', f_gap: 'Пауза между попытками',
    f_notify: 'Уведомлять', n_both: 'О бане и разбане', n_unban: 'Только о разбане', n_ban: 'Только о бане', n_none: 'Не уведомлять',
    f_enabled: 'Проверять по расписанию', f_adv: 'Тонкая настройка', f_tls: 'TLS и данные',
    // settings
    st_title: 'Настройки раздела', st_paused: 'Пауза плановых проверок', st_conc: 'Адресов одновременно', st_keep: 'Хранить историю, дней',
    st_probes: 'Точки замера по умолчанию', st_control: 'Контрольные точки по умолчанию', st_confirm: 'Подтверждать смену вердикта повторной проверкой',
    st_confirm_after: 'Через сколько перепроверять', st_digest: 'Ежедневная сводка в Telegram (время хаба)', st_digest_hint: 'Пусто: без сводки. Маршрут: событие «Баны ТСПУ»',
    // history
    h_title: 'История {0}', h_events: 'Смены вердикта', h_runs: 'Замеры', h_none: 'Пока пусто', h_days: 'За {0} дн.',
  },
  en: {
    title: 'TSPU / IP bans', subtitle: 'Addresses DPI may ban: the whole exchange (SSH key exchange, TLS and data past 16 KB) from chosen points on a schedule',
    add: 'Add addresses', run_all: 'Check all', settings: 'Settings', paused: 'Scheduled checks are paused',
    search: 'Search: address, label, tag', all: 'All',
    v_open: 'Reachable', v_banned: 'Banned', v_partial: 'Partly', v_down: 'Server down', v_unknown: 'No data',
    s_open: 'gets through', s_blackhole: 'no TCP: IP ban', s_refused: 'port closed (RST)', s_dpi: 'TCP up, handshake cut (DPI)',
    s_freeze: 'data froze', s_error: 'error', s_unsupported: 'agent lacks reach, update it', s_unknown: 'no answer (point offline)',
    sh_open: 'OK', sh_blackhole: 'SYN', sh_refused: 'RST', sh_dpi: 'DPI', sh_freeze: '16K', sh_error: 'ERR', sh_unsupported: 'old', sh_unknown: '—',
    address: 'Address', verdict: 'Verdict', points: 'Points', last: 'Checked', next: 'next {0}', running: 'checking…', off: 'off',
    control: 'control', since: 'since {0}', bytes: '{0} B', attempt: 'attempt {0}', stage: 'stage: {0}',
    empty: 'No addresses', empty_hint: 'Add addresses that may be banned: one per line, host:port or a subnet up to /24 works too.',
    run: 'Check now', edit: 'Edit', history: 'History', del: 'Delete', enable: 'Enable', disable: 'Disable',
    selected: 'Selected: {0}', started: 'Checks started: {0}', added: 'Added: {0}', added_none: 'All of these are watched already',
    del_title: 'Delete addresses?', del_body: '{0} addresses are deleted with their history.',
    f_add: 'New addresses', f_edit: 'Address', f_addresses: 'Addresses', f_addresses_hint: 'One per line: 1.2.3.4, 1.2.3.4:443, host.example, 10.0.0.0/28 (up to /24). After # is a comment.',
    f_address: 'Address or host', f_port: 'Port', f_label: 'Label', f_label_hint: 'A node name, say', f_note: 'Note', f_tags: 'Tags',
    f_mode: 'Check with', m_ssh: 'SSH: key exchange', m_tls: 'TLS + data', m_http: 'Plain HTTP', m_banner: 'Banner / own request', m_connect: 'TCP only',
    m_hint_ssh: 'A full SSH key exchange up to the password prompt: a plain nc -z passes under a ban, this does not.',
    m_hint_tls: 'A TLS handshake with a browser fingerprint and a GET read up to a byte count: catches the ~16 KB freeze.',
    m_hint_http: 'A GET over plain HTTP read up to a byte count.', m_hint_banner: 'Waits for the server\'s first bytes (or the answer to your line).',
    m_hint_connect: 'Only the TCP handshake: catches an IP ban, not DPI.',
    f_sni: 'SNI', f_sni_hint: 'Empty: no SNI (like ipsni)', f_hello: 'ClientHello fingerprint', f_path: 'Path', f_min: 'Bytes to read', f_min_hint: 'Over 16384 to catch the freeze',
    f_stall: 'Stall, ms', f_stall_hint: 'Silence longer than this is a freeze', f_hostkey: 'Host key fingerprint', f_hostkey_hint: 'SHA256:…; a mismatch is an error (interception)',
    f_send: 'Send a line', f_timeout: 'Attempt timeout', f_probes: 'Measuring points', f_probes_hint: 'Empty: the tab\'s default points, or every server if none are set',
    f_control: 'Control points', f_control_hint: 'Optional. Abroad: if they fail too, the server is down, not banned. With none, a failed measurement is a ban. A point in both lists measures',
    f_cmode: 'What control points do', f_cmode_hint: 'A light check needs no firewall opening for them on the measured port: a TSPU ban takes the whole address',
    cm_same: 'the same as measuring', cm_ping: 'ping', cm_tcp: 'TCP to a port', f_cport: 'Control port', f_cport_hint: 'An RST also means the server is alive. Empty: the same port',
    f_sched: 'Schedule', sched_every: 'Interval', sched_at: 'Once a day', f_every: 'Every', f_at: 'At (hub time)',
    f_attempts: 'Attempts per point', f_attempts_hint: 'A point fails only when every attempt fails', f_gap: 'Pause between attempts',
    f_notify: 'Notify', n_both: 'Ban and unban', n_unban: 'Unban only', n_ban: 'Ban only', n_none: 'Never',
    f_enabled: 'Check on schedule', f_adv: 'Fine tuning', f_tls: 'TLS and data',
    st_title: 'Tab settings', st_paused: 'Pause scheduled checks', st_conc: 'Addresses at once', st_keep: 'Keep history, days',
    st_probes: 'Default measuring points', st_control: 'Default control points', st_confirm: 'Confirm a verdict change with a re-check',
    st_confirm_after: 'Re-check after', st_digest: 'Daily Telegram digest (hub time)', st_digest_hint: 'Empty: no digest. Route: the "TSPU bans" event',
    h_title: 'History of {0}', h_events: 'Verdict changes', h_runs: 'Runs', h_none: 'Nothing yet', h_days: '{0} d',
  },
};

const verdictColor: Record<BanVerdict, string> = { open: 'teal', banned: 'red', partial: 'yellow', down: 'gray', unknown: 'gray' };
const stateColor: Record<BanState, string> = {
  open: 'teal', blackhole: 'red', dpi: 'orange', freeze: 'yellow', refused: 'gray', error: 'grape', unsupported: 'gray', unknown: 'gray',
};
// Badges in a squeezed table cell must not truncate to "ДОСТУ…".
const noClip = { root: { flexShrink: 0, overflow: 'visible' }, label: { overflow: 'visible' } } as const;
const verdicts: BanVerdict[] = ['banned', 'partial', 'open', 'down', 'unknown'];
const hellos = ['chrome', 'firefox', 'safari', 'go'];

type T = ReturnType<typeof useT<typeof L['ru']>>;

function PointBadge({ p, t }: { p: BanPoint; t: T }) {
  const lines = [
    `${p.name || p.probe}${p.control ? ` · ${t('control')}` : ''}`,
    t(`s_${p.state}` as 's_open'),
    p.stage ? t('stage', p.stage) : '',
    p.state === 'freeze' && p.bytes ? t('bytes', p.bytes) : '',
    p.ms ? `${Math.round(p.ms)} ms` : '',
    p.attempt && p.attempt > 1 ? t('attempt', p.attempt) : '',
    p.info ?? '', p.error ?? '',
    p.since ? t('since', clock(p.since, true)) : '',
  ].filter(Boolean);
  return (
    <Tooltip multiline maw={360} label={<Stack gap={0}>{lines.map((l, i) => <Text key={i} size="xs">{l}</Text>)}</Stack>}>
      <Badge variant={p.control ? 'outline' : 'light'} color={stateColor[p.state]} size="sm" radius="sm" style={{ cursor: 'default', minWidth: 44 }}>
        {t(`sh_${p.state}` as 'sh_open')}
      </Badge>
    </Tooltip>
  );
}

function Verdict({ row, t }: { row: BanRow; t: T }) {
  return (
    <Stack gap={2} style={{ whiteSpace: 'nowrap' }}>
      <Badge styles={noClip} color={verdictColor[row.verdict]} variant={row.verdict === 'unknown' ? 'outline' : 'filled'}>{t(`v_${row.verdict}` as 'v_open')}</Badge>
      {row.since && row.verdict !== 'unknown' && <Text size="xs" c="dimmed">{t('since', clock(row.since, true))}</Text>}
    </Stack>
  );
}

const blank: BanTarget = { address: '', enabled: true, mode: 'ssh', attempts: 2, notify: 'both' };

function TargetForm({ open, initial, onClose, probes }: { open: boolean; initial: BanTarget | null; onClose: () => void; probes: { value: string; label: string }[] }) {
  const t = useT(L);
  const c = useCommon();
  const editing = initial?.id != null;
  const [v, setV] = useState<BanTarget>(initial ?? blank);
  const [lines, setLines] = useState('');
  const [sched, setSched] = useState<'every' | 'at'>(initial?.at ? 'at' : 'every');
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<BanTarget>) => setV((o) => ({ ...o, ...p }));
  const num = (x: string | number) => (typeof x === 'number' ? x : undefined);

  const save = async () => {
    setBusy(true);
    const body: BanTarget = { ...v, every: sched === 'every' ? v.every : undefined, at: sched === 'at' ? v.at : undefined };
    try {
      if (editing) {
        await api('PUT', `/api/v1/bans/${v.id}`, body);
        notifyOk(c('saved'));
      } else {
        const res = await api<{ added: BanTarget[] }>('POST', '/api/v1/bans', { target: body, addresses: lines.split('\n') });
        notifyOk(res.added.length ? t('added', res.added.length) : t('added_none'));
      }
      await queryClient.invalidateQueries({ queryKey: ['bans'] });
      onClose();
    } catch (e) {
      notifyError(e);
    } finally {
      setBusy(false);
    }
  };

  const tls = v.mode === 'tls' || v.mode === 'http';
  return (
    <Modal opened={open} onClose={onClose} size="lg" title={<Text fw={650}>{editing ? t('f_edit') : t('f_add')}</Text>}>
      <Stack gap="sm">
        {editing ? (
          <Group grow align="flex-start">
            <TextInput label={t('f_address')} value={v.address} onChange={(e) => set({ address: e.currentTarget.value })} />
            <NumberInput label={t('f_port')} min={1} max={65535} value={v.port ?? ''} onChange={(x) => set({ port: num(x) })} maw={140} />
          </Group>
        ) : (
          <Textarea label={t('f_addresses')} description={t('f_addresses_hint')} autosize minRows={4} maxRows={12} value={lines}
            onChange={(e) => setLines(e.currentTarget.value)} styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }} />
        )}
        <Group grow align="flex-start">
          <TextInput label={t('f_label')} placeholder={t('f_label_hint')} value={v.label ?? ''} onChange={(e) => set({ label: e.currentTarget.value })} />
          <TagsInput label={t('f_tags')} value={v.tags ?? []} onChange={(x) => set({ tags: x })} clearable />
        </Group>
        <Select label={t('f_mode')} description={t(`m_hint_${v.mode}` as 'm_hint_ssh')} allowDeselect={false} value={v.mode}
          data={(['ssh', 'tls', 'http', 'banner', 'connect'] as const).map((m) => ({ value: m, label: t(`m_${m}` as 'm_ssh') }))}
          onChange={(m) => set({ mode: (m ?? 'ssh') as BanTarget['mode'] })} />
        {!editing && (
          <NumberInput label={t('f_port')} min={1} max={65535} value={v.port ?? ''} placeholder={v.mode === 'tls' ? '443' : v.mode === 'http' ? '80' : '22'}
            onChange={(x) => set({ port: num(x) })} maw={200} />
        )}
        {v.mode === 'tls' && (
          <Group grow align="flex-start">
            <TextInput label={t('f_sni')} placeholder={t('f_sni_hint')} value={v.sni ?? ''} onChange={(e) => set({ sni: e.currentTarget.value })} />
            <Select label={t('f_hello')} data={hellos} value={v.hello || 'chrome'} onChange={(x) => set({ hello: x ?? undefined })} allowDeselect={false} />
          </Group>
        )}
        {v.mode === 'ssh' && (
          <TextInput label={t('f_hostkey')} description={t('f_hostkey_hint')} placeholder="SHA256:…" value={v.host_key ?? ''} onChange={(e) => set({ host_key: e.currentTarget.value })} />
        )}
        {v.mode === 'banner' && <TextInput label={t('f_send')} value={v.send ?? ''} onChange={(e) => set({ send: e.currentTarget.value })} />}
        <MultiSelect label={t('f_probes')} description={t('f_probes_hint')} data={probes} value={v.probes ?? []} onChange={(x) => set({ probes: x })} searchable clearable />
        <MultiSelect label={t('f_control')} description={t('f_control_hint')} data={probes} value={v.control ?? []} onChange={(x) => set({ control: x })} searchable clearable />
        {!!v.control?.length && (
          <Group align="flex-end" grow>
            <Stack gap={4}>
              <Text size="sm" fw={500}>{t('f_cmode')}</Text>
              <Text size="xs" c="dimmed">{t('f_cmode_hint')}</Text>
              <SegmentedControl value={v.control_mode || 'same'} onChange={(x) => set({ control_mode: x === 'same' ? undefined : x as 'ping' | 'tcp' })}
                data={(['same', 'ping', 'tcp'] as const).map((m) => ({ value: m, label: t(`cm_${m}` as 'cm_same') }))} />
            </Stack>
            {v.control_mode === 'tcp' && (
              <NumberInput label={t('f_cport')} description={t('f_cport_hint')} min={1} max={65535} placeholder={String(v.port || '')}
                value={v.control_port ?? ''} onChange={(x) => set({ control_port: typeof x === 'number' && x > 0 ? x : undefined })} />
            )}
          </Group>
        )}
        <Stack gap={4}>
          <Text size="sm" fw={500}>{t('f_sched')}</Text>
          <Group align="flex-end">
            <SegmentedControl value={sched} onChange={(x) => setSched(x as 'every' | 'at')} data={[{ value: 'every', label: t('sched_every') }, { value: 'at', label: t('sched_at') }]} />
            {sched === 'every' ? (
              <Select w={160} aria-label={t('f_every')} data={['15m', '30m', '1h', '3h', '6h', '12h', '24h']} value={v.every || '24h'} onChange={(x) => set({ every: x ?? undefined })} allowDeselect={false} />
            ) : (
              <TextInput w={120} aria-label={t('f_at')} placeholder="04:00" value={v.at ?? ''} onChange={(e) => set({ at: e.currentTarget.value })} />
            )}
          </Group>
        </Stack>
        <Select label={t('f_notify')} allowDeselect={false} value={v.notify ?? 'both'} onChange={(x) => set({ notify: (x ?? 'both') as BanTarget['notify'] })}
          data={(['both', 'unban', 'ban', 'none'] as const).map((n) => ({ value: n, label: t(`n_${n}` as 'n_both') }))} />
        <Accordion variant="contained">
          <Accordion.Item value="adv">
            <Accordion.Control>{t('f_adv')}</Accordion.Control>
            <Accordion.Panel>
              <Stack gap="sm">
                {tls && (
                  <Group grow align="flex-start">
                    <TextInput label={t('f_path')} placeholder="/" value={v.path ?? ''} onChange={(e) => set({ path: e.currentTarget.value })} />
                    <NumberInput label={t('f_min')} description={t('f_min_hint')} min={0} step={4096} placeholder="32768" value={v.min_bytes ?? ''} onChange={(x) => set({ min_bytes: num(x) })} />
                  </Group>
                )}
                <Group grow align="flex-start">
                  <NumberInput label={t('f_stall')} description={t('f_stall_hint')} min={500} step={500} placeholder="8000" value={v.stall_ms ?? ''} onChange={(x) => set({ stall_ms: num(x) })} />
                  <TextInput label={t('f_timeout')} placeholder="20s" value={v.timeout ?? ''} onChange={(e) => set({ timeout: e.currentTarget.value })} />
                </Group>
                <Group grow align="flex-start">
                  <NumberInput label={t('f_attempts')} description={t('f_attempts_hint')} min={1} max={10} value={v.attempts ?? 2} onChange={(x) => set({ attempts: num(x) })} />
                  <TextInput label={t('f_gap')} placeholder="5s" value={v.gap ?? ''} onChange={(e) => set({ gap: e.currentTarget.value })} />
                </Group>
                <Textarea label={t('f_note')} autosize minRows={2} value={v.note ?? ''} onChange={(e) => set({ note: e.currentTarget.value })} />
              </Stack>
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>
        <Switch label={t('f_enabled')} checked={v.enabled} onChange={(e) => set({ enabled: e.currentTarget.checked })} />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>{c('cancel')}</Button>
          <Button loading={busy} onClick={save} disabled={editing ? !v.address : !lines.trim()}>{editing ? c('save') : c('add')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function SettingsModal({ open, initial, onClose, probes }: { open: boolean; initial: BanSettings; onClose: () => void; probes: { value: string; label: string }[] }) {
  const t = useT(L);
  const c = useCommon();
  const [s, setS] = useState<BanSettings>(initial);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<BanSettings>) => setS((o) => ({ ...o, ...p }));
  const save = async () => {
    setBusy(true);
    try {
      await api('PUT', '/api/v1/bans/settings', s);
      await queryClient.invalidateQueries({ queryKey: ['bans'] });
      notifyOk(c('saved'));
      onClose();
    } catch (e) {
      notifyError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened={open} onClose={onClose} size="lg" title={<Text fw={650}>{t('st_title')}</Text>}>
      <Stack gap="sm">
        <Switch label={t('st_paused')} checked={!!s.paused} onChange={(e) => set({ paused: e.currentTarget.checked })} />
        <Group grow>
          <NumberInput label={t('st_conc')} min={1} max={32} placeholder="4" value={s.concurrency || ''} onChange={(x) => set({ concurrency: typeof x === 'number' ? x : 0 })} />
          <NumberInput label={t('st_keep')} min={1} max={3650} placeholder="90" value={s.keep_days || ''} onChange={(x) => set({ keep_days: typeof x === 'number' ? x : 0 })} />
        </Group>
        <MultiSelect label={t('st_probes')} description={t('f_probes_hint')} data={probes} value={s.probes ?? []} onChange={(x) => set({ probes: x })} searchable clearable />
        <MultiSelect label={t('st_control')} description={t('f_control_hint')} data={probes} value={s.control ?? []} onChange={(x) => set({ control: x })} searchable clearable />
        <Switch label={t('st_confirm')} checked={s.confirm !== false} onChange={(e) => set({ confirm: e.currentTarget.checked })} />
        {s.confirm !== false && (
          <TextInput label={t('st_confirm_after')} placeholder="2m" value={s.confirm_after ?? ''} onChange={(e) => set({ confirm_after: e.currentTarget.value })} maw={200} />
        )}
        <TextInput label={t('st_digest')} description={t('st_digest_hint')} placeholder="09:00" value={s.digest ?? ''} onChange={(e) => set({ digest: e.currentTarget.value })} maw={320} />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>{c('cancel')}</Button>
          <Button loading={busy} onClick={save}>{c('save')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function HistoryDrawer({ row, onClose }: { row: BanRow | null; onClose: () => void }) {
  const t = useT(L);
  const { lang } = useLang();
  const [days, setDays] = useState('30');
  const q = useBanHistory(row?.id ?? null, Number(days));
  const runs = useMemo(() => {
    const by = new Map<string, Map<string, BanPoint | { state: BanState; stage?: string; bytes?: number }>>();
    for (const r of q.data?.results ?? []) {
      if (!by.has(r.at)) by.set(r.at, new Map());
      by.get(r.at)!.set(r.probe, r);
    }
    return [...by.entries()];
  }, [q.data]);
  const cols = useMemo(() => [...new Set((q.data?.results ?? []).map((r) => r.probe))], [q.data]);
  const names = new Map((row?.points ?? []).map((p) => [p.probe, p.name || p.probe]));
  return (
    <Drawer opened={!!row} onClose={onClose} position="right" size="xl" title={<Text fw={650}>{t('h_title', row?.label || (row ? `${row.address}:${row.port}` : ''))}</Text>}>
      <Stack>
        <SegmentedControl value={days} onChange={setDays} data={['1', '7', '30', '90'].map((d) => ({ value: d, label: t('h_days', d) }))} />
        <Text fw={600}>{t('h_events')}</Text>
        {q.isLoading ? <Skeleton h={60} /> : !q.data?.events.length ? <Text c="dimmed" size="sm">{t('h_none')}</Text> : (
          <Stack gap={6}>
            {q.data.events.map((e, i) => (
              <Card key={i} padding="xs" withBorder>
                <Group gap="xs">
                  <Text size="xs" c="dimmed" w={110}>{clock(e.at, true)}</Text>
                  <Badge color={verdictColor[e.from]} variant="light">{t(`v_${e.from}` as 'v_open')}</Badge>→
                  <Badge color={verdictColor[e.to]}>{t(`v_${e.to}` as 'v_open')}</Badge>
                </Group>
                {(e.changes ?? []).map((ch, j) => (
                  <Text key={j} size="xs" ml={118}>{ch.Name || ch.Probe}: {t(`s_${ch.From}` as 's_open')} → <b>{t(`s_${ch.To}` as 's_open')}</b></Text>
                ))}
              </Card>
            ))}
          </Stack>
        )}
        <Text fw={600}>{t('h_runs')}</Text>
        {!runs.length ? <Text c="dimmed" size="sm">{t('h_none')}</Text> : (
          <ScrollArea>
            <Table striped withTableBorder fz="xs">
              <Table.Thead><Table.Tr><Table.Th /> {cols.map((p) => <Table.Th key={p}>{names.get(p) ?? p}</Table.Th>)}</Table.Tr></Table.Thead>
              <Table.Tbody>
                {runs.map(([at, m]) => (
                  <Table.Tr key={at}>
                    <Table.Td style={{ whiteSpace: 'nowrap' }} title={ago(at, lang)}>{clock(at, true)}</Table.Td>
                    {cols.map((p) => {
                      const r = m.get(p);
                      return <Table.Td key={p}>{r && <Badge size="xs" variant="light" color={stateColor[r.state]}>{t(`sh_${r.state}` as 'sh_open')}</Badge>}</Table.Td>;
                    })}
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}
      </Stack>
    </Drawer>
  );
}

export default function Bans() {
  const t = useT(L);
  const c = useCommon();
  const { lang } = useLang();
  const admin = useIsAdmin();
  const q = useBans();
  const pr = useProbes();
  const [search, setSearch] = useState('');
  const [verdict, setVerdict] = useState('all');
  const [tag, setTag] = useState<string | null>(null);
  const [sel, setSel] = useState<number[]>([]);
  const [form, setForm] = useState<{ open: boolean; t: BanTarget | null; key: number }>({ open: false, t: null, key: 0 });
  const [settings, setSettings] = useState<{ open: boolean; key: number }>({ open: false, key: 0 });
  const [hist, setHist] = useState<BanRow | null>(null);

  const probes = useMemo(() => (pr.data?.probes ?? []).map((p) => ({ value: p.id, label: `${p.name}${p.region ? ` · ${p.region}` : ''}${p.online ? '' : ' (offline)'}` })), [pr.data]);
  const rows = q.data?.targets ?? [];
  const tags = useMemo(() => [...new Set(rows.flatMap((r) => r.tags ?? []))].sort(), [rows]);
  const shown = rows.filter((r) => {
    if (verdict !== 'all' && r.verdict !== verdict) return false;
    if (tag && !(r.tags ?? []).includes(tag)) return false;
    const s = search.trim().toLowerCase();
    return !s || `${r.address}:${r.port} ${r.label ?? ''} ${(r.tags ?? []).join(' ')} ${r.note ?? ''}`.toLowerCase().includes(s);
  });
  const counts = Object.fromEntries(verdicts.map((v) => [v, rows.filter((r) => r.verdict === v).length]));
  // Matrix columns: every point seen on the shown rows, measuring first.
  const cols = useMemo(() => {
    const m = new Map<string, { name: string; control: boolean }>();
    for (const r of shown) for (const p of r.points) if (!m.has(p.probe)) m.set(p.probe, { name: p.name || p.probe, control: !!p.control });
    return [...m.entries()].sort((a, b) => Number(a[1].control) - Number(b[1].control) || a[1].name.localeCompare(b[1].name));
  }, [shown]);

  const act = async (path: string, body: unknown, done: (r: Record<string, number>) => string) => {
    try {
      const r = await api<Record<string, number>>('POST', path, body);
      notifyOk(done(r));
      await queryClient.invalidateQueries({ queryKey: ['bans'] });
    } catch (e) {
      notifyError(e);
    }
  };
  const runIds = (ids: number[]) => act('/api/v1/bans/run', { ids }, (r) => t('started', r.started ?? 0));
  const enableIds = (ids: number[], enabled: boolean) => act('/api/v1/bans/enable', { ids, enabled }, () => c('saved'));
  const deleteIds = (ids: number[]) => confirmThen({
    title: t('del_title'), body: t('del_body', ids.length), confirm: c('delete'), cancel: c('cancel'),
    onConfirm: () => { void act('/api/v1/bans/delete', { ids }, () => c('deleted')).then(() => setSel([])); },
  });

  if (q.error) return <QueryError error={q.error} onRetry={() => q.refetch()} />;
  const allSel = shown.length > 0 && shown.every((r) => sel.includes(r.id!));

  return (
    <>
      <PageHeader title={t('title')} subtitle={t('subtitle')} right={admin && (
        <Group gap="xs">
          <Button variant="default" leftSection={<IconSettings size={16} />} onClick={() => setSettings({ open: true, key: settings.key + 1 })}>{t('settings')}</Button>
          <Button variant="default" leftSection={<IconRefresh size={16} />} onClick={() => runIds([])} disabled={!rows.length}>{t('run_all')}</Button>
          <Button leftSection={<IconPlus size={16} />} onClick={() => setForm({ open: true, t: null, key: form.key + 1 })}>{t('add')}</Button>
        </Group>
      )} />
      {q.data?.settings.paused && <Alert color="yellow" mb="md" icon={<IconPlayerPause size={16} />}>{t('paused')}</Alert>}
      {q.isLoading ? <Skeleton h={200} /> : !rows.length ? (
        <Empty icon={IconShieldOff} title={t('empty')}>{t('empty_hint')}</Empty>
      ) : (
        <Stack gap="sm">
          <Group gap="sm" wrap="wrap">
            <TextInput placeholder={t('search')} value={search} onChange={(e) => setSearch(e.currentTarget.value)} w={260} />
            <SegmentedControl value={verdict} onChange={setVerdict}
              data={[{ value: 'all', label: `${t('all')} ${rows.length}` }, ...verdicts.filter((v) => counts[v]).map((v) => ({ value: v, label: `${t(`v_${v}` as 'v_open')} ${counts[v]}` }))]} />
            {tags.length > 0 && <Select placeholder="#" data={tags} value={tag} onChange={setTag} clearable w={160} />}
            {admin && sel.length > 0 && (
              <Group gap={6}>
                <Text size="sm" c="dimmed">{t('selected', sel.length)}</Text>
                <Button size="xs" variant="light" onClick={() => runIds(sel)}>{t('run')}</Button>
                <Button size="xs" variant="light" onClick={() => enableIds(sel, true)}>{t('enable')}</Button>
                <Button size="xs" variant="light" onClick={() => enableIds(sel, false)}>{t('disable')}</Button>
                <Button size="xs" variant="light" color="red" onClick={() => deleteIds(sel)}>{t('del')}</Button>
              </Group>
            )}
          </Group>
          <Card padding={0}>
            <ScrollArea>
              <Table highlightOnHover verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    {admin && <Table.Th w={36}><Checkbox checked={allSel} indeterminate={!allSel && sel.length > 0} onChange={() => setSel(allSel ? [] : shown.map((r) => r.id!))} aria-label="all" /></Table.Th>}
                    <Table.Th>{t('address')}</Table.Th>
                    <Table.Th>{t('verdict')}</Table.Th>
                    {cols.map(([id, p]) => (
                      <Table.Th key={id} style={{ whiteSpace: 'nowrap' }}>
                        <Text size="xs" fw={600} c={p.control ? 'dimmed' : undefined}>{p.name}</Text>
                        {p.control && <Text size="10px" c="dimmed">{t('control')}</Text>}
                      </Table.Th>
                    ))}
                    <Table.Th>{t('last')}</Table.Th>
                    <Table.Th w={40} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {shown.map((r) => {
                    const byProbe = new Map(r.points.map((p) => [p.probe, p]));
                    return (
                      <Table.Tr key={r.id} style={{ opacity: r.enabled ? 1 : 0.55 }}>
                        {admin && <Table.Td><Checkbox checked={sel.includes(r.id!)} onChange={() => setSel((s) => (s.includes(r.id!) ? s.filter((x) => x !== r.id) : [...s, r.id!]))} aria-label={r.address} /></Table.Td>}
                        <Table.Td>
                          <Group gap={6} wrap="nowrap" style={{ whiteSpace: 'nowrap' }}>
                            {r.label && <Text fw={600} size="sm">{r.label}</Text>}
                            <Text ff="monospace" size="sm" c={r.label ? 'dimmed' : undefined}>{r.address}:{r.port}</Text>
                            <Badge size="xs" variant="outline" styles={noClip}>{r.mode}</Badge>
                          </Group>
                          {(r.tags?.length || r.note) && (
                            <Group gap={4} mt={2}>
                              {(r.tags ?? []).map((g) => <Badge key={g} size="xs" variant="dot">{g}</Badge>)}
                              {r.note && <Text size="xs" c="dimmed" lineClamp={1}>{r.note}</Text>}
                            </Group>
                          )}
                        </Table.Td>
                        <Table.Td><Verdict row={r} t={t} /></Table.Td>
                        {cols.map(([id]) => {
                          const p = byProbe.get(id);
                          return <Table.Td key={id}>{p ? <PointBadge p={p} t={t} /> : null}</Table.Td>;
                        })}
                        <Table.Td style={{ whiteSpace: 'nowrap' }}>
                          {r.running ? <Text size="xs" c="blue">{t('running')}</Text> : (
                            <>
                              <Text size="xs">{r.last_run ? ago(r.last_run, lang) : '—'}</Text>
                              <Text size="xs" c="dimmed">{!r.enabled ? t('off') : r.next ? t('next', clock(r.next, true)) : ''}</Text>
                            </>
                          )}
                        </Table.Td>
                        <Table.Td>
                          <Menu position="bottom-end" withinPortal>
                            <Menu.Target><ActionIcon variant="subtle" aria-label="menu"><IconDots size={16} /></ActionIcon></Menu.Target>
                            <Menu.Dropdown>
                              <Menu.Item leftSection={<IconHistory size={14} />} onClick={() => setHist(r)}>{t('history')}</Menu.Item>
                              {admin && (
                                <>
                                  <Menu.Item leftSection={<IconRefresh size={14} />} onClick={() => runIds([r.id!])}>{t('run')}</Menu.Item>
                                  <Menu.Item leftSection={<IconPencil size={14} />} onClick={() => setForm({ open: true, t: r, key: form.key + 1 })}>{t('edit')}</Menu.Item>
                                  <Menu.Item leftSection={r.enabled ? <IconPlayerPause size={14} /> : <IconPlayerPlay size={14} />} onClick={() => enableIds([r.id!], !r.enabled)}>
                                    {r.enabled ? t('disable') : t('enable')}
                                  </Menu.Item>
                                  <Menu.Item color="red" leftSection={<IconTrash size={14} />} onClick={() => deleteIds([r.id!])}>{t('del')}</Menu.Item>
                                </>
                              )}
                            </Menu.Dropdown>
                          </Menu>
                        </Table.Td>
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </ScrollArea>
          </Card>
        </Stack>
      )}
      {form.open && <TargetForm key={form.key} open onClose={() => setForm({ ...form, open: false })} initial={form.t ? stripRow(form.t) : null} probes={probes} />}
      {settings.open && q.data && <SettingsModal key={settings.key} open onClose={() => setSettings({ ...settings, open: false })} initial={q.data.settings} probes={probes} />}
      <HistoryDrawer row={hist} onClose={() => setHist(null)} />
    </>
  );
}

/** stripRow keeps a row's settings and drops its live state before editing. */
function stripRow(r: BanTarget | BanRow): BanTarget {
  const { verdict: _v, since: _s, last_run: _l, next: _n, running: _r, points: _p, created_at: _c, ...rest } = r as BanRow;
  return rest;
}
