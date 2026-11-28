import {
  Alert, Anchor, Badge, Box, Button, Card, Drawer, Group, ScrollArea, Skeleton, Stack, Table, Tabs, Text, Tooltip,
} from '@mantine/core';
import { IconAlertTriangle, IconBan, IconLockOpen, IconShieldCheck, IconShieldLock, IconUserCheck } from '@tabler/icons-react';
import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { api, queryClient, useAbuse, useAbuseUser, useTrialHwid, useTrials, type AbuseEvent, type AbuseRow, type TrialCase } from '../api';
import { confirmThen } from '../components/guards';
import { Empty, Section } from '../components/Cards';
import { clickableRow, notifyError, notifyOk, PageHeader, QueryError } from '../components/Misc';
import { Dot } from '../components/Status';
import { ago, clock, since } from '../format';
import { useCommon, useLang, useT } from '../i18n';
import { status } from '../theme';

const L = {
  ru: {
    title: 'Антифрод', subtitle: 'Клиенты, которые сидят с намного большего числа адресов, чем позволяет лимит устройств',
    mode_off: 'Выключен', mode_notify: 'Уведомления', mode_ban: 'Уведомления и блокировка', settings: 'Настройки',
    off_hint: 'Антифрод выключен. Включить: Настройки → Remnawave → Антифрод.',
    cover: 'Ноды ответили {0} из {1} · опрос {2}', cover_wait: 'Ещё не опрашивал', users: 'пользователей в панели: {0}',
    client: 'Клиент', limit: 'Лимит', now: 'Сейчас', now_net: 'Подсетей /{0}', addrs: '{0} адр.', network: 'Подсеть', day: 'За 24 ч', nodes: 'Ноды', state: 'Состояние', last: 'Последнее событие',
    s_banned: 'заблокирован', s_ban: 'выше порога блокировки {0}', s_notify: 'выше порога {0}', s_ok: 'в норме',
    a_notify: 'уведомление', a_would_ban: 'был бы заблокирован', a_ban: 'заблокирован', a_ban_failed: 'не удалось заблокировать', a_enable: 'разблокирован вручную',
    empty: 'Подозрительных клиентов нет', empty_hint: 'Здесь появятся клиенты выше порога и все, по кому были события за неделю.',
    addresses: 'Адреса', prefix: 'Адрес', org: 'Оператор', first: 'Впервые', seen: 'Последний раз', history: 'История', no_addr: 'Адресов за срок хранения нет',
    allow: 'В белый список', allow_title: 'Добавить в белый список?', allow_body: 'Пользователь {0} больше не будет проверяться: ни уведомлений, ни блокировки. Убрать можно в настройках антифрода.', allow_ok: 'Добавлен в белый список',
    enable: 'Разблокировать', enable_title: 'Разблокировать в панели?', enable_body: 'Подписка пользователя {0} снова включится в Remnawave, отсчёт антифрода начнётся заново.', enable_ok: 'Подписка включена',
    tg: 'Telegram',
    tab_addr: 'Адреса', tab_trials: 'Триалы',
    tr_empty: 'Повторных триалов нет', tr_empty_hint: 'Здесь появятся триалы, которые зашли с устройства, где уже был другой аккаунт.',
    tr_off_hint: 'Проверка триалов выключена. Включить: Настройки → Remnawave → Повторные триалы.',
    tr_new: 'Новый триал', tr_prev: 'Прежний аккаунт', tr_device: 'Устройство', tr_added: 'Добавлено', tr_action: 'Действие',
    tr_polled: 'Опрос {0}', tr_wait: 'Ещё не опрашивал',
    ta_notify: 'уведомление', ta_disable: 'отключён', ta_disable_failed: 'не удалось отключить', ta_spared: 'пощажён', ta_already_disabled: 'уже отключён', ta_pending: 'прервано — проверьте в панели',
    tm_off: 'Выключено', tm_notify: 'Уведомления', tm_disable: 'Уведомления и отключение',
    tr_devices: 'Аккаунты на устройстве', tr_user: 'Аккаунт', tr_hwid: 'HWID', tr_ip: 'Адрес', tr_created: 'Создано', tr_no_dev: 'Устройств нет',
    tr_disable: 'Отключить', tr_enable: 'Включить', tr_allow: 'В белый список',
    tr_disable_title: 'Отключить триал?', tr_disable_body: 'Подписка {0} будет отключена в панели, а её подключения оборваны.', tr_disable_ok: 'Триал отключён',
    tr_enable_title: 'Включить подписку?', tr_enable_body: 'Подписка {0} снова включится в Remnawave.', tr_enable_ok: 'Подписка включена',
    tr_allow_title: 'Добавить в белый список?', tr_allow_body: 'Пользователь {0} больше не будет проверяться на повторные триалы и антифродом.', tr_allow_ok: 'Добавлен в белый список',
  },
  en: {
    title: 'Antifraud', subtitle: 'Subscribers connecting from far more addresses than their device limit allows',
    mode_off: 'Off', mode_notify: 'Notify', mode_ban: 'Notify and ban', settings: 'Settings',
    off_hint: 'The antifraud is off. Turn it on in Settings → Remnawave → Antifraud.',
    cover: 'Nodes answered: {0} of {1} · polled {2}', cover_wait: 'Not polled yet', users: 'users in the panel: {0}',
    client: 'Subscriber', limit: 'Limit', now: 'Now', now_net: '/{0} networks', addrs: '{0} addr.', network: 'Network', day: '24 h', nodes: 'Nodes', state: 'State', last: 'Last event',
    s_banned: 'banned', s_ban: 'over the ban threshold {0}', s_notify: 'over the threshold {0}', s_ok: 'normal',
    a_notify: 'notice', a_would_ban: 'would be banned', a_ban: 'banned', a_ban_failed: 'ban failed', a_enable: 'unbanned by hand',
    empty: 'No suspicious subscribers', empty_hint: 'Subscribers over a threshold show here, and everyone with an event this week.',
    addresses: 'Addresses', prefix: 'Address', org: 'Operator', first: 'First seen', seen: 'Last seen', history: 'History', no_addr: 'No addresses within the retention',
    allow: 'Allowlist', allow_title: 'Add to the allowlist?', allow_body: 'User {0} will no longer be judged: no messages, no bans. Remove it in the antifraud settings.', allow_ok: 'Added to the allowlist',
    enable: 'Unban', enable_title: 'Unban in the panel?', enable_body: 'The subscription of user {0} is turned back on in Remnawave and its count starts over.', enable_ok: 'Subscription enabled',
    tg: 'Telegram',
    tab_addr: 'Addresses', tab_trials: 'Trials',
    tr_empty: 'No repeat trials', tr_empty_hint: 'Trials that showed up on a device another account already had appear here.',
    tr_off_hint: 'The trial check is off. Turn it on in Settings → Remnawave → Repeat trials.',
    tr_new: 'New trial', tr_prev: 'Previous account', tr_device: 'Device', tr_added: 'Added', tr_action: 'Action',
    tr_polled: 'Polled {0}', tr_wait: 'Not polled yet',
    ta_notify: 'notice', ta_disable: 'disabled', ta_disable_failed: 'disable failed', ta_spared: 'spared', ta_already_disabled: 'already disabled', ta_pending: 'interrupted — check the panel',
    tm_off: 'Off', tm_notify: 'Notify', tm_disable: 'Notify and disable',
    tr_devices: 'Accounts on this device', tr_user: 'Account', tr_hwid: 'HWID', tr_ip: 'Address', tr_created: 'Created', tr_no_dev: 'No devices',
    tr_disable: 'Disable', tr_enable: 'Enable', tr_allow: 'Allowlist',
    tr_disable_title: 'Disable the trial?', tr_disable_body: 'The subscription of {0} is disabled in the panel and its connections are closed.', tr_disable_ok: 'Trial disabled',
    tr_enable_title: 'Enable the subscription?', tr_enable_body: 'The subscription of {0} is turned back on in Remnawave.', tr_enable_ok: 'Subscription enabled',
    tr_allow_title: 'Add to the allowlist?', tr_allow_body: 'User {0} will no longer be judged for repeat trials or by the antifraud.', tr_allow_ok: 'Added to the allowlist',
  },
};

function useEventText() {
  const t = useT(L);
  return (e: AbuseEvent) => (e.action === 'ban' && e.error ? t('a_ban_failed') : t(`a_${e.action}` as 'a_notify'));
}

function who(r: { user: { id: number; username?: string } }) {
  return r.user.username ? `${r.user.username} · ${r.user.id}` : String(r.user.id);
}

function StateCell({ row }: { row: AbuseRow }) {
  const t = useT(L);
  const { lang } = useLang();
  if (row.ban_failed) return <Badge color="orange" variant="light" tt="none" leftSection={<IconAlertTriangle size={12} />}>{t('a_ban_failed')}</Badge>;
  if (row.banned_at) return <Badge color="red" variant="light" tt="none" leftSection={<IconBan size={12} />}>{t('s_banned')}</Badge>;
  if (row.level === 'ban') return <Badge color="red" variant="outline" tt="none">{t('s_ban', row.since ? since(row.since, lang) : '')}</Badge>;
  if (row.level === 'notify') return <Badge color="orange" variant="outline" tt="none">{t('s_notify', row.since ? since(row.since, lang) : '')}</Badge>;
  return <Text size="sm" c="dimmed">{t('s_ok')}</Text>;
}

function UserDrawer({ id, onClose }: { id: number | null; onClose: () => void }) {
  const t = useT(L);
  const c = useCommon();
  const q = useAbuseUser(id);
  const evText = useEventText();
  const [busy, setBusy] = useState('');
  const d = q.data;
  const act = (kind: 'allow' | 'enable') => {
    if (id == null) return;
    confirmThen({
      title: t(`${kind}_title`), body: t(`${kind}_body`, d?.user.username || id), confirm: t(kind), cancel: c('cancel'),
      onConfirm: async () => {
        setBusy(kind);
        try {
          await api('POST', `/api/v1/abuse/${id}/${kind}`);
          notifyOk(t(`${kind}_ok`));
          await queryClient.invalidateQueries({ queryKey: ['abuse'] });
          if (kind === 'allow') await queryClient.invalidateQueries({ queryKey: ['settings'] });
        } catch (e) {
          notifyError(e);
        } finally {
          setBusy('');
        }
      },
    });
  };
  const banned = (!!d?.state.banned_at && !d?.state.ban_failed) || d?.user.status === 'DISABLED';
  return (
    <Drawer opened={id != null} onClose={onClose} position="right" size="lg" title={d ? <Text fw={700}>{who(d)}</Text> : null}>
      {q.isLoading || !d ? <Skeleton h={200} /> : (
        <Stack gap="lg">
          <Group gap="sm">
            {d.user.telegram_id ? <Badge variant="light">{t('tg')} {d.user.telegram_id}</Badge> : null}
            <Badge variant="light" color="gray">{t('limit')}: {d.user.limit}</Badge>
            {d.user.status && <Badge variant="light" color={d.user.status === 'ACTIVE' ? 'teal' : 'red'}>{d.user.status}</Badge>}
          </Group>
          <Group gap="sm">
            <Button variant="light" leftSection={<IconUserCheck size={16} />} loading={busy === 'allow'} onClick={() => act('allow')}>{t('allow')}</Button>
            {banned && <Button variant="light" color="teal" leftSection={<IconLockOpen size={16} />} loading={busy === 'enable'} onClick={() => act('enable')}>{t('enable')}</Button>}
          </Group>
          <Section title={t('addresses')}>
            {d.addresses.length === 0 ? <Text size="sm" c="dimmed">{t('no_addr')}</Text> : (
              <ScrollArea type="auto">
                <Table striped miw={760}>
                  <Table.Thead><Table.Tr><Table.Th>{t('prefix')}</Table.Th><Table.Th>{t('network')}</Table.Th><Table.Th>{t('org')}</Table.Th><Table.Th>{t('nodes')}</Table.Th><Table.Th>{t('first')}</Table.Th><Table.Th>{t('seen')}</Table.Th></Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {d.addresses.map((a) => (
                      <Table.Tr key={a.prefix}>
                        <Table.Td><Text size="sm" ff="monospace">{a.prefix}</Text></Table.Td>
                        <Table.Td><Text size="sm" ff="monospace" c="dimmed">{a.network && a.network !== a.prefix ? a.network : '—'}</Text></Table.Td>
                        <Table.Td><Text size="sm">{a.org ? [a.org, a.asn?.toUpperCase()].filter(Boolean).join(' · ') : '—'}</Text></Table.Td>
                        <Table.Td><Text size="sm">{a.nodes.join(', ')}</Text></Table.Td>
                        <Table.Td><Text size="sm">{clock(a.first, true)}</Text></Table.Td>
                        <Table.Td><Text size="sm">{clock(a.last, true)}</Text></Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            )}
          </Section>
          <Section title={t('history')}>
            <Stack gap={6}>
              {d.events.map((e, i) => (
                <Group key={i} gap={8} wrap="nowrap" align="flex-start">
                  <Text size="sm" c="dimmed" miw={120}>{clock(e.at, true)}</Text>
                  <Box>
                    <Text size="sm" fw={600}>{evText(e)}</Text>
                    <Text size="xs" c="dimmed">{t('limit')} {e.limit} · {t('now')} {e.now} · {t('day')} {e.day}{e.nodes.length ? ` · ${e.nodes.join(', ')}` : ''}</Text>
                    {e.error && <Text size="xs" c="red">{e.error}</Text>}
                  </Box>
                </Group>
              ))}
            </Stack>
          </Section>
        </Stack>
      )}
    </Drawer>
  );
}

function Addresses() {
  const t = useT(L);
  const { lang } = useLang();
  const q = useAbuse();
  const evText = useEventText();
  const [open, setOpen] = useState<number | null>(null);
  if (q.isError) return <QueryError error={q.error} onRetry={() => q.refetch()} />;
  const v = q.data;
  const cov = v?.coverage;
  const grouped = !!v?.ipv4_prefix && v.ipv4_prefix < 32;
  return (
    <>
      {!v ? <Skeleton h={240} radius="lg" /> : (
        <Stack gap="lg">
          {cov?.mode === 'off' && <Alert color="gray" variant="light">{t('off_hint')}</Alert>}
          {cov?.mode !== 'off' && (
            <Group gap={8} wrap="nowrap" align="flex-start">
              <Dot color={!cov?.at ? status.unknown : cov.answered === 0 ? status.down : cov.answered < cov.nodes ? status.partial : status.ok} />
              <Text size="sm" style={{ marginTop: -4 }}>
                {cov?.at ? t('cover', cov.answered, cov.nodes, ago(cov.at, lang)) : t('cover_wait')}
                {cov?.users ? ` · ${t('users', cov.users)}` : ''}
              </Text>
              {cov?.error && <Tooltip label={cov.error} multiline maw={420}><IconAlertTriangle size={16} color="var(--mantine-color-orange-6)" /></Tooltip>}
            </Group>
          )}
          {v.rows.length === 0 ? (
            <Empty icon={IconShieldCheck} title={t('empty')}><Text size="sm" c="dimmed">{t('empty_hint')}</Text></Empty>
          ) : (
            <Card padding={0}>
              <ScrollArea type="auto">
                <Table highlightOnHover miw={820} verticalSpacing="sm">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>{t('client')}</Table.Th><Table.Th ta="right">{t('limit')}</Table.Th><Table.Th ta="right">{grouped ? t('now_net', v.ipv4_prefix ?? 20) : t('now')}</Table.Th>
                      <Table.Th ta="right">{t('day')}</Table.Th><Table.Th>{t('nodes')}</Table.Th><Table.Th>{t('state')}</Table.Th><Table.Th>{t('last')}</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {v.rows.map((r) => (
                      <Table.Tr key={r.user.id} {...clickableRow(() => setOpen(r.user.id))}>
                        <Table.Td>
                          <Text size="sm" fw={600}>{r.user.username || r.user.id}</Text>
                          <Text size="xs" c="dimmed" ff="monospace">{r.user.id}{r.user.telegram_id ? ` · tg ${r.user.telegram_id}` : ''}</Text>
                        </Table.Td>
                        <Table.Td ta="right"><Text size="sm" className="uf-num">{r.limit}</Text></Table.Td>
                        <Table.Td ta="right"><Text size="sm" fw={700} className="uf-num">{r.now || '—'}</Text>
                          {grouped && !!r.addrs && r.addrs !== r.now && <Text size="xs" c="dimmed" className="uf-num">{t('addrs', r.addrs)}</Text>}
                        </Table.Td>
                        <Table.Td ta="right"><Text size="sm" className="uf-num">{r.day || '—'}</Text></Table.Td>
                        <Table.Td><Text size="sm" lineClamp={1}>{(r.nodes ?? []).join(', ') || '—'}</Text></Table.Td>
                        <Table.Td><StateCell row={r} /></Table.Td>
                        <Table.Td>
                          {r.last_event ? (
                            <Box>
                              <Text size="sm" c={r.last_event.error ? 'red' : undefined}>{evText(r.last_event)}</Text>
                              <Text size="xs" c="dimmed">{ago(r.last_event.at, lang)}</Text>
                            </Box>
                          ) : <Text size="sm" c="dimmed">—</Text>}
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            </Card>
          )}
        </Stack>
      )}
      <UserDrawer id={open} onClose={() => setOpen(null)} />
    </>
  );
}

const ACTION_COLOR: Record<string, string> = { notify: 'blue', disable: 'red', disable_failed: 'orange', spared: 'teal', already_disabled: 'gray', pending: 'yellow' };

function trialWho(id: number, name?: string) {
  return name ? `${name} · ${id}` : String(id);
}

function ActionBadge({ c }: { c: TrialCase }) {
  const t = useT(L);
  const key = c.action || 'pending';
  return (
    <Box>
      <Badge color={ACTION_COLOR[key] ?? 'gray'} variant="light" tt="none">{t(`ta_${key}` as 'ta_notify')}</Badge>
      {c.error && <Text size="xs" c="red" mt={2} lineClamp={2}>{c.error}</Text>}
    </Box>
  );
}

function deviceText(c: { platform?: string; model?: string; os?: string }) {
  return [c.platform, c.model, c.os].filter(Boolean).join(' · ') || '—';
}

function TrialDrawer({ c, onClose }: { c: TrialCase | null; onClose: () => void }) {
  const t = useT(L);
  const cm = useCommon();
  const q = useTrialHwid(c?.hash ?? null);
  const [busy, setBusy] = useState('');
  const d = q.data;
  const act = (kind: 'disable' | 'enable' | 'allow') => {
    if (!c) return;
    const run = async () => {
      setBusy(kind);
      try {
        await api('POST', `/api/v1/trials/${c.trial}/${kind}`);
        notifyOk(t(`tr_${kind}_ok`));
        await queryClient.invalidateQueries({ queryKey: ['trials'] });
        if (kind === 'allow') await queryClient.invalidateQueries({ queryKey: ['settings'] });
      } catch (e) {
        notifyError(e);
      } finally {
        setBusy('');
      }
    };
    confirmThen({ title: t(`tr_${kind}_title`), body: t(`tr_${kind}_body`, c.trial_name || c.trial), confirm: t(`tr_${kind}`), cancel: cm('cancel'), onConfirm: run });
  };
  return (
    <Drawer opened={c != null} onClose={onClose} position="right" size="xl" title={c ? <Text fw={700}>{trialWho(c.trial, c.trial_name)}</Text> : null}>
      {c && (
        <Stack gap="lg">
          <Group gap="sm" align="flex-start">
            <Badge variant="light" color="gray" tt="none">{deviceText(c)}</Badge>
            <ActionBadge c={c} />
          </Group>
          <Group gap="sm">
            <Button variant="light" color="red" leftSection={<IconBan size={16} />} loading={busy === 'disable'} onClick={() => act('disable')}>{t('tr_disable')}</Button>
            <Button variant="light" color="teal" leftSection={<IconLockOpen size={16} />} loading={busy === 'enable'} onClick={() => act('enable')}>{t('tr_enable')}</Button>
            <Button variant="light" leftSection={<IconUserCheck size={16} />} loading={busy === 'allow'} onClick={() => act('allow')}>{t('tr_allow')}</Button>
          </Group>
          <Section title={t('tr_devices')}>
            {q.isLoading || !d ? <Skeleton h={120} /> : d.devices.length === 0 ? <Text size="sm" c="dimmed">{t('tr_no_dev')}</Text> : (
              <ScrollArea type="auto">
                <Table striped miw={820}>
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>{t('tr_user')}</Table.Th><Table.Th>{t('tr_device')}</Table.Th><Table.Th>{t('tr_hwid')}</Table.Th><Table.Th>{t('tr_ip')}</Table.Th><Table.Th>{t('tr_created')}</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {d.devices.map((x, i) => (
                      <Table.Tr key={`${x.user}-${i}`}>
                        <Table.Td>
                          <Text size="sm" fw={x.user === c.trial ? 700 : 400}>{trialWho(x.user, x.username)}</Text>
                          {x.status && <Text size="xs" c={x.status === 'ACTIVE' ? 'teal' : 'red'}>{x.status}</Text>}
                        </Table.Td>
                        <Table.Td><Text size="sm">{deviceText(x)}</Text></Table.Td>
                        <Table.Td><Text size="xs" ff="monospace" style={{ wordBreak: 'break-all' }}>{x.hwid}</Text></Table.Td>
                        <Table.Td><Text size="sm" ff="monospace">{x.ip || '—'}</Text></Table.Td>
                        <Table.Td><Text size="sm">{clock(x.created, true)}</Text></Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            )}
          </Section>
        </Stack>
      )}
    </Drawer>
  );
}

function Trials() {
  const t = useT(L);
  const { lang } = useLang();
  const q = useTrials();
  const [open, setOpen] = useState<TrialCase | null>(null);
  if (q.isError) return <QueryError error={q.error} onRetry={() => q.refetch()} />;
  const v = q.data;
  if (!v) return <Skeleton h={240} radius="lg" />;
  return (
    <>
      <Stack gap="lg">
        {v.mode === 'off' && <Alert color="gray" variant="light">{t('tr_off_hint')}</Alert>}
        {v.mode !== 'off' && (
          <Group gap={8} wrap="nowrap" align="flex-start">
            <Dot color={v.error ? status.down : v.at ? status.ok : status.unknown} />
            <Text size="sm" style={{ marginTop: -4 }}>{v.at ? t('tr_polled', ago(v.at, lang)) : t('tr_wait')}</Text>
            {v.error && <Tooltip label={v.error} multiline maw={420}><IconAlertTriangle size={16} color="var(--mantine-color-orange-6)" /></Tooltip>}
          </Group>
        )}
        {v.cases.length === 0 ? (
          <Empty icon={IconShieldCheck} title={t('tr_empty')}><Text size="sm" c="dimmed">{t('tr_empty_hint')}</Text></Empty>
        ) : (
          <Card padding={0}>
            <ScrollArea type="auto">
              <Table highlightOnHover miw={860} verticalSpacing="sm">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>{t('tr_new')}</Table.Th><Table.Th>{t('tr_prev')}</Table.Th><Table.Th>{t('tr_device')}</Table.Th>
                    <Table.Th>{t('tr_added')}</Table.Th><Table.Th>{t('tr_action')}</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {v.cases.map((c) => (
                    <Table.Tr key={`${c.trial}-${c.hash}`} {...clickableRow(() => setOpen(c))}>
                      <Table.Td><Text size="sm" fw={600}>{trialWho(c.trial, c.trial_name)}</Text></Table.Td>
                      <Table.Td><Text size="sm">{trialWho(c.previous, c.previous_name)}</Text></Table.Td>
                      <Table.Td><Text size="sm">{deviceText(c)}</Text></Table.Td>
                      <Table.Td><Text size="sm">{c.device_at ? clock(c.device_at, true) : '—'}</Text></Table.Td>
                      <Table.Td><ActionBadge c={c} /></Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </ScrollArea>
          </Card>
        )}
      </Stack>
      <TrialDrawer c={open} onClose={() => setOpen(null)} />
    </>
  );
}

export default function Abuse() {
  const t = useT(L);
  const q = useAbuse();
  const [params, setParams] = useSearchParams();
  const tab = params.get('tab') === 'trials' ? 'trials' : 'addr';
  const tq = useTrials();
  const cov = q.data?.coverage;
  // The badge is the mode of the tab on screen: the antifraud's or the trial check's.
  const mode = tab === 'trials' ? tq.data?.mode : cov?.mode;
  const shown = tab === 'trials' ? tq.data != null : cov != null;
  const modeColor = mode === 'ban' || mode === 'disable' ? 'red' : mode === 'off' ? 'gray' : 'orange';
  const modeText = tab === 'trials' ? t(`tm_${mode || 'notify'}` as 'tm_off') : t(`mode_${mode || 'notify'}` as 'mode_off');
  return (
    <>
      <PageHeader
        title={t('title')} subtitle={t('subtitle')}
        right={shown && (
          <Group gap="sm">
            <Badge size="lg" variant="light" color={modeColor} leftSection={<IconShieldLock size={14} />}>{modeText}</Badge>
            <Anchor component={Link} to="/settings/remnawave" size="sm">{t('settings')}</Anchor>
          </Group>
        )}
      />
      <Tabs value={tab} onChange={(v) => setParams(v === 'trials' ? { tab: 'trials' } : {}, { replace: true })}>
        <Tabs.List mb="lg">
          <Tabs.Tab value="addr">{t('tab_addr')}</Tabs.Tab>
          <Tabs.Tab value="trials">{t('tab_trials')}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="addr"><Addresses /></Tabs.Panel>
        <Tabs.Panel value="trials"><Trials /></Tabs.Panel>
      </Tabs>
    </>
  );
}
