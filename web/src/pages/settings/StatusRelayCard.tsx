import { Alert, Badge, Button, Group, MultiSelect, PasswordInput, Select, SimpleGrid, Switch, Table, Text, TextInput } from '@mantine/core';
import { IconAlertTriangle, IconCircleCheck, IconCloudUpload, IconPlugConnected } from '@tabler/icons-react';
import { useState } from 'react';
import { ApiError, queryClient, STATUS_RELAY_STATE_KEY, testStatusRelay, useStatusPages, useStatusRelayState, type StatusRelayConfig, type StatusRelayPage } from '../../api';
import { notifyError } from '../../components/Misc';
import { compactDuration, MASK, SaveBar, SettingsCard, useSettingsDraft } from '../../components/SettingsKit';
import { ago } from '../../format';
import { useLang, useT } from '../../i18n';

const L = {
  ru: {
    title: 'Публикация через ретранслятор',
    desc: 'Хаб сам отправляет подписанные снимки страниц на публичный ретранслятор: на роутере ничего открывать не нужно.',
    enabled: 'Включено', url: 'Адрес ретранслятора', url_hint: 'https://status.example.com', secret: 'Секрет', secret_hint: 'Тот же, что у ретранслятора, не короче 32 байт',
    secret_kept: 'Сохранён. Оставьте пустым, чтобы не менять', secret_reenter: 'Адрес изменён: введите секрет заново', pages: 'Страницы', pages_hint: 'Пусто — все страницы', pages_ph: 'Все страницы',
    interval: 'Как часто отправлять', test: 'Проверить', test_dirty: 'Сначала сохраните изменения', test_ok: 'Отправлено',
    test_failed: 'Не отправлено: {0} из {1}',
    re_known_unreadable: 'не удалось прочитать список уже отправленных страниц', re_no_builder: 'у хаба нет сборщика страниц статуса',
    re_pages_unreadable: 'не удалось прочитать страницы статуса',
    note: 'Если выключить публикацию или сменить адрес, страницы останутся на прежнем ретрансляторе и со временем пометятся устаревшими. Интервал должен быть не больше 2 минут, а UF_STATUS_STALE на ретрансляторе — больше интервала плюс 2 минуты.',
    page: 'Страница', last_ok: 'Последняя отправка', last_err: 'Ошибка', never: 'ещё не отправлялась', round_err: 'Круг отправки',
    removing: 'удаляется', off_state: 'Публикация выключена', none: 'Страниц для отправки нет',
    http: 'HTTP {0}', h401: 'подпись/секрет', h403: 'адрес хаба не разрешён', h409: 'повтор (не новее)',
    h413: 'слишком большая', h507: 'лимит страниц', h408: 'временно', h429: 'временно', h503: 'временно',
    h429_limited: 'отказ после неверных подписей',
  },
  en: {
    title: 'Publish through a relay',
    desc: 'The hub pushes signed snapshots of its status pages to a public relay: nothing has to be opened on your router.',
    enabled: 'Enabled', url: 'Relay address', url_hint: 'https://status.example.com', secret: 'Secret', secret_hint: 'The same as on the relay, at least 32 bytes',
    secret_kept: 'Saved. Leave empty to keep it', secret_reenter: 'The address changed: enter the secret again', pages: 'Pages', pages_hint: 'Empty: all pages', pages_ph: 'All pages',
    interval: 'Push every', test: 'Test', test_dirty: 'Save the changes first', test_ok: 'Pushed',
    test_failed: 'Not pushed: {0} of {1}',
    re_known_unreadable: 'the list of pages pushed before could not be read', re_no_builder: 'the hub has no status page builder',
    re_pages_unreadable: 'the status pages could not be read',
    note: "Turning the relay off or changing its address leaves the pages on the old relay, and they will show as stale. The interval must stay at 2 minutes or less, and the relay's UF_STATUS_STALE must stay above the interval plus 2 minutes.",
    page: 'Page', last_ok: 'Last push', last_err: 'Error', never: 'not pushed yet', round_err: 'Push round',
    removing: 'removing', off_state: 'Publishing is off', none: 'No pages to push',
    http: 'HTTP {0}', h401: 'signature/secret', h403: 'hub address not allowed', h409: 'replay (not newer)',
    h413: 'too large', h507: 'page limit', h408: 'temporary', h429: 'temporary', h503: 'temporary',
    h429_limited: 'refused after bad signatures',
  },
};

const INTERVALS = ['10s', '30s', '1m', '2m'];
const WORDED = [401, 403, 408, 409, 413, 429, 503, 507];
const ROUND_ERRORS = ['known_unreadable', 'no_builder', 'pages_unreadable'];

type T = (k: string, ...a: (string | number)[]) => string;

/** statusWord names the relay's last HTTP answer; network and build failures have none (status 0) and show last_error only.
 *  A 429 the hub classes as an error is the relay's failure limit (a wrong secret), not a busy relay. */
function statusWord(t: T, code?: number, state?: string) {
  if (code == null || code <= 0) return '';
  if (code === 429 && state === 'error') return `${code} · ${t('h429_limited')}`;
  return WORDED.includes(code) ? `${code} · ${t(`h${code}`)}` : t('http', code);
}

function ResultsTable({ rows, t }: { rows: StatusRelayPage[]; t: T }) {
  const { lang } = useLang();
  return (
    <Table.ScrollContainer minWidth={520}>
      <Table verticalSpacing="xs" fz="sm">
        <Table.Thead>
          <Table.Tr><Table.Th>{t('page')}</Table.Th><Table.Th>{t('last_ok')}</Table.Th><Table.Th>{t('last_err')}</Table.Th></Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((r) => {
            const bad = !!r.last_error || (r.state !== undefined && r.state !== '' && r.state !== 'ok' && !!r.last_status);
            return (
              <Table.Tr key={r.slug}>
                <Table.Td>
                  <Text ff="monospace" size="sm" span>{r.slug}</Text>
                  {r.removing && <Badge ml={6} size="xs" variant="light" color="gray">{t('removing')}</Badge>}
                </Table.Td>
                <Table.Td>{r.last_ok ? ago(r.last_ok, lang) : <Text size="sm" c="dimmed" span>{t('never')}</Text>}</Table.Td>
                <Table.Td>
                  {bad ? (
                    <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>
                      {[statusWord(t, r.last_status, r.state), r.last_error].filter(Boolean).join(' — ')}
                    </Text>
                  ) : <Text size="sm" c="dimmed" span>—</Text>}
                </Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  );
}

/** StatusRelayCard edits status_relay and shows how the pushes go. */
export function StatusRelayCard() {
  const t = useT(L) as T;
  const s = useSettingsDraft();
  const pages = useStatusPages();
  const { draft, update, managed, server } = s;
  const stateQ = useStatusRelayState(!!server?.config.status_relay);
  const [testing, setTesting] = useState(false);
  // The round the Test button ran: its result line shows until a newer round comes in.
  const [tested, setTested] = useState<{ round?: string; failed: number; total: number } | null>(null);

  if (!draft) return null;
  const r = draft.status_relay;
  const m = managed.status_relay;
  const saved = server?.config.status_relay;
  const secretSaved = saved?.secret === MASK;
  const setR = (fn: (x: StatusRelayConfig) => void) => update((d) => { if (d.status_relay) fn(d.status_relay); });
  const st = stateQ.data;
  const rows = st?.results ?? [];
  const testShown = tested && st && st.last_round === tested.round && !st.error;
  const roundError = st?.error_code && ROUND_ERRORS.includes(st.error_code) ? t(`re_${st.error_code}`) : st?.error;
  const dirty = JSON.stringify(draft.status_relay ?? null) !== JSON.stringify(saved ?? null);
  const slugs = (pages.data ?? []).map((p) => ({ value: p.slug, label: p.slug }));
  const interval = compactDuration(r?.interval) || '30s';
  const intervalOptions = INTERVALS.includes(interval) ? INTERVALS : [...INTERVALS, interval];

  const test = async () => {
    setTesting(true);
    try {
      const res = await testStatusRelay();
      // The test's answer is the live state: the card goes on from it with the next poll.
      // A poll still in flight must not land after it with an older round.
      await queryClient.cancelQueries({ queryKey: STATUS_RELAY_STATE_KEY });
      queryClient.setQueryData(STATUS_RELAY_STATE_KEY, res);
      const all = res.results ?? [];
      setTested({ round: res.last_round, failed: all.filter((x) => x.state !== 'ok').length, total: all.length });
    } catch (e) {
      notifyError(e as ApiError);
    } finally {
      setTesting(false);
    }
  };

  return (
    <>
      <SettingsCard
        icon={IconCloudUpload}
        title={t('title')}
        description={t('desc')}
        managed={m}
        right={
          <Switch
            label={t('enabled')}
            checked={!!r}
            disabled={m}
            onChange={(e) => {
              const on = e.currentTarget.checked;
              update((d) => { d.status_relay = on ? { url: '', secret: '', interval: '30s' } : null; });
            }}
          />
        }
      >
        {r && (
          <>
            <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
              <TextInput
                label={t('url')}
                placeholder={t('url_hint')}
                value={r.url}
                disabled={m}
                onChange={(e) => { const v = e.currentTarget.value.trim(); setR((x) => { x.url = v; }); }}
                styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 13 } }}
              />
              <PasswordInput
                label={t('secret')}
                description={t('secret_hint')}
                placeholder={r.secret === MASK ? t('secret_kept') : ''}
                value={r.secret === MASK ? '' : r.secret}
                error={!m && r.secret === MASK && r.url !== saved?.url ? t('secret_reenter') : undefined}
                disabled={m}
                onChange={(e) => { const v = e.currentTarget.value.trim(); setR((x) => { x.secret = v || (secretSaved ? MASK : ''); }); }}
                autoComplete="off"
                styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 13 } }}
              />
              <MultiSelect
                label={t('pages')}
                description={t('pages_hint')}
                placeholder={r.pages?.length ? undefined : t('pages_ph')}
                data={slugs}
                value={r.pages ?? []}
                disabled={m}
                searchable
                clearable
                onChange={(v) => setR((x) => { x.pages = v.length ? v : undefined; })}
              />
              <Select
                label={t('interval')}
                data={intervalOptions}
                value={interval}
                disabled={m}
                allowDeselect={false}
                onChange={(v) => v && setR((x) => { x.interval = v; })}
              />
            </SimpleGrid>
            <Text size="xs" c="dimmed">{t('note')}</Text>
            <Group gap="sm" wrap="wrap">
              <Button
                variant="light"
                leftSection={<IconPlugConnected size={16} />}
                loading={testing}
                disabled={!saved || dirty}
                title={dirty ? t('test_dirty') : undefined}
                onClick={test}
              >
                {t('test')}
              </Button>
              {testShown && tested.total > 0 && tested.failed === 0 && (
                <Group gap={6} wrap="nowrap" c="teal"><IconCircleCheck size={16} /><Text size="sm">{t('test_ok')}</Text></Group>
              )}
              {testShown && tested.failed > 0 && (
                <Group gap={6} wrap="nowrap" c="red"><IconAlertTriangle size={16} /><Text size="sm">{t('test_failed', tested.failed, tested.total)}</Text></Group>
              )}
            </Group>
          </>
        )}
        {!r && <Text size="sm" c="dimmed">{t('off_state')}</Text>}
        {st?.configured && st.error && <Alert color="red" variant="light">{t('round_err')}: {roundError}</Alert>}
        {st?.configured && rows.length > 0 && <ResultsTable rows={rows} t={t} />}
        {st?.configured && rows.length === 0 && !st.error && <Text size="sm" c="dimmed">{t('none')}</Text>}
      </SettingsCard>
      <SaveBar dirty={s.dirty} saving={s.saving} onSave={s.save} onReset={s.reset} />
    </>
  );
}
