import {
  Accordion, Alert, Badge, Button, Group, MultiSelect, NumberInput, ScrollArea, SegmentedControl, Select, Stack, Switch, Table, Text, Textarea, TextInput,
} from '@mantine/core';
import { IconAlertCircle, IconEye } from '@tabler/icons-react';
import { useState } from 'react';
import { api, ApiError, type CheckConfig } from '../../api';
import { useT } from '../../i18n';
import { presetFor, uaPresets } from '../../userAgents';

const L = {
  ru: {
    sub: 'URL подписки', sub_hint: 'Каждая локация подписки станет отдельной проверкой. Берите подписку тестового пользователя.',
    client: 'Клиент', client_hint: 'Панель отдаёт формат и список хостов под клиента: Happ и INCY получают JSON с балансерами',
    client_custom: 'Свой User-Agent', client_none: 'Без User-Agent', g_happ: 'Happ', g_incy: 'INCY', g_other: 'Другие',
    links_note: 'этому клиенту панель отдаёт список ссылок, без балансеров',
    ua: 'User-Agent', ua_hint: 'Выбор клиента подставляет его User-Agent и заголовки устройства; поле можно править',
    filter: 'Брать только (regex по имени)', exclude: 'Исключить (regex по имени)',
    protocols: 'Протоколы', protocols_ph: 'все',
    balancers: 'Балансеры', bal_all: 'Каждый сервер', bal_first: 'Только первый',
    balancers_hint: 'Конфиг с балансером содержит несколько серверов: проверять каждый или только основной',
    group_by: 'Группировать', gb_sub: 'В группу проверки', gb_config: 'По конфигу', gb_country: 'По флагу страны', gb_protocol: 'По протоколу', gb_host: 'По серверу',
    name_tpl: 'Шаблон имени', name_tpl_hint: '{name} {config} {tag} {protocol} {host} {port} {endpoint} {country} {n}. Пусто: имя из подписки',
    max: 'Не больше локаций', max_hint: '0: без ограничения', refresh: 'Обновлять подписку каждые',
    stubs: 'Проверять заглушки', stubs_hint: 'Хосты на 127.0.0.1, 0.0.0.0 и порт 0: панели так выводят строки-объявления («обновите приложение»)',
    request: 'Запрос подписки: устройство и заголовки',
    hwid: 'HWID (x-hwid)', hwid_ph: 'авто', hwid_hint: 'Пусто: постоянный id из URL, одно устройство в панели. off: не отправлять',
    headers: 'Заголовки', headers_hint: 'По одному на строку: Имя: значение. Пустое значение убирает заголовок по умолчанию (x-device-os, x-device-model)',
    preview: 'Показать локации', previewing: 'Скачиваем подписку…', preview_sum: 'В мониторинг: {0} из {1}',
    col_name: 'Локация', col_group: 'Группа', col_target: 'Адрес', col_state: '',
    s_ok: 'проверка', s_filter: 'не прошла фильтр', s_exclude: 'исключена', s_protocol: 'другой протокол', s_stub: 'заглушка', s_balancer: 'резерв балансера', s_limit: 'сверх лимита',
    no_url: 'Сначала укажите URL подписки',
  },
  en: {
    sub: 'Subscription URL', sub_hint: 'Every location in it becomes its own check. Use a canary user’s subscription.',
    client: 'Client', client_hint: 'The panel picks the format and host list per client: Happ and INCY get JSON with balancers',
    client_custom: 'Custom User-Agent', client_none: 'No User-Agent', g_happ: 'Happ', g_incy: 'INCY', g_other: 'Other',
    links_note: 'the panel answers this client with a list of links, no balancers',
    ua: 'User-Agent', ua_hint: 'Picking a client fills in its User-Agent and device headers; the field stays editable',
    filter: 'Only take (regex on the name)', exclude: 'Exclude (regex on the name)',
    protocols: 'Protocols', protocols_ph: 'all',
    balancers: 'Balancers', bal_all: 'Every server', bal_first: 'First only',
    balancers_hint: 'A balancer config holds several servers: check each of them or only the main one',
    group_by: 'Group by', gb_sub: 'The check’s group', gb_config: 'Config', gb_country: 'Country flag', gb_protocol: 'Protocol', gb_host: 'Server',
    name_tpl: 'Name template', name_tpl_hint: '{name} {config} {tag} {protocol} {host} {port} {endpoint} {country} {n}. Empty: the name from the subscription',
    max: 'At most locations', max_hint: '0: no cap', refresh: 'Refresh the subscription every',
    stubs: 'Check stubs', stubs_hint: 'Hosts on 127.0.0.1, 0.0.0.0 or port 0: panels use them for notice lines ("update the app")',
    request: 'Subscription request: device and headers',
    hwid: 'HWID (x-hwid)', hwid_ph: 'auto', hwid_hint: 'Empty: a stable id from the URL, one device in the panel. off: send none',
    headers: 'Headers', headers_hint: 'One per line: Name: value. An empty value drops a default header (x-device-os, x-device-model)',
    preview: 'Show locations', previewing: 'Downloading the subscription…', preview_sum: 'To monitor: {0} of {1}',
    col_name: 'Location', col_group: 'Group', col_target: 'Address', col_state: '',
    s_ok: 'check', s_filter: 'filtered out', s_exclude: 'excluded', s_protocol: 'other protocol', s_stub: 'stub', s_balancer: 'balancer spare', s_limit: 'over the cap',
    no_url: 'Enter the subscription URL first',
  },
};

type Xray = NonNullable<CheckConfig['xray']>;

interface PlanRow { id: string; name: string; group?: string; config?: string; tag?: string; protocol: string; endpoint: string; skip?: string }
interface Preview { rows: PlanRow[]; total: number; kept: number }

const protocolOptions = ['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria', 'hysteria2', 'tuic', 'wireguard', 'socks', 'http'];

/** headersText shows a header map as "Name: value" lines. */
export function headersText(h?: Record<string, string>) {
  return Object.entries(h ?? {}).map(([k, v]) => `${k}: ${v}`).join('\n');
}

/** parseHeaders reads "Name: value" lines; an empty value is kept (it drops a default header). */
export function parseHeaders(s: string): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  for (const line of s.split('\n')) {
    const i = line.indexOf(':');
    const k = (i < 0 ? line : line.slice(0, i)).trim();
    if (k) out[k] = i < 0 ? '' : line.slice(i + 1).trim();
  }
  return Object.keys(out).length ? out : undefined;
}

export function SubscriptionFields({ check, x, setX, refresh, setRefresh, refreshOptions }: {
  check: CheckConfig; x: Xray; setX: (x: Xray) => void;
  refresh: string; setRefresh: (v: string) => void; refreshOptions: { value: string; label: string }[];
}) {
  const t = useT(L);
  const [headers, setHeaders] = useState(() => headersText(x.headers));
  const [preview, setPreview] = useState<Preview | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const preset = presetFor(x.user_agent);
  const client = preset ? preset.value : x.user_agent ? 'custom' : 'none';
  const clientData = [
    { group: t('g_happ'), items: uaPresets.filter((p) => p.group === 'happ').map((p) => ({ value: p.value, label: p.label })) },
    { group: t('g_incy'), items: uaPresets.filter((p) => p.group === 'incy').map((p) => ({ value: p.value, label: p.label })) },
    {
      group: t('g_other'), items: [
        ...uaPresets.filter((p) => p.group === 'other').map((p) => ({ value: p.value, label: p.label })),
        { value: 'custom', label: t('client_custom') }, { value: 'none', label: t('client_none') },
      ],
    },
  ];

  const setHeadersText = (s: string) => {
    setHeaders(s);
    setX({ ...x, headers: parseHeaders(s) });
  };

  const pickClient = (v: string | null) => {
    if (!v || v === 'custom') return;
    if (v === 'none') { setX({ ...x, user_agent: '' }); return; }
    const p = uaPresets.find((q) => q.value === v);
    if (!p) return;
    // The device headers follow the client; any other header stays.
    const prev = presetFor(x.user_agent);
    const h = { ...(x.headers ?? {}) };
    for (const k of Object.keys(prev?.headers ?? {})) delete h[k];
    Object.assign(h, p.headers ?? {});
    const text = headersText(h);
    setHeaders(text);
    setX({ ...x, user_agent: p.ua, headers: Object.keys(h).length ? h : undefined });
  };

  const runPreview = async () => {
    setErr('');
    if (!x.subscription) { setErr(t('no_url')); return; }
    setBusy(true);
    try {
      setPreview(await api<Preview>('POST', '/api/v1/subscriptions/preview', { id: check.id || 'sub', name: check.name, group: check.group, type: 'xray', xray: x }));
    } catch (e) {
      setPreview(null);
      setErr(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Stack gap="sm">
      <TextInput label={t('sub')} description={t('sub_hint')} value={x.subscription ?? ''} onChange={(e) => setX({ ...x, subscription: e.currentTarget.value.trim() })} required />
      <Group grow align="flex-start">
        <Select label={t('client')} description={preset?.links ? t('links_note') : t('client_hint')} data={clientData} value={client} onChange={pickClient} allowDeselect={false} maxDropdownHeight={340} />
        <TextInput label={t('ua')} description={t('ua_hint')} value={x.user_agent ?? ''} onChange={(e) => setX({ ...x, user_agent: e.currentTarget.value })}
          styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 12 } }} />
      </Group>
      <Group grow align="flex-start">
        <TextInput label={t('filter')} value={x.filter ?? ''} onChange={(e) => setX({ ...x, filter: e.currentTarget.value })} />
        <TextInput label={t('exclude')} value={x.exclude ?? ''} onChange={(e) => setX({ ...x, exclude: e.currentTarget.value })} />
      </Group>
      <Group grow align="flex-start">
        <MultiSelect label={t('protocols')} placeholder={x.protocols?.length ? undefined : t('protocols_ph')} data={protocolOptions} value={x.protocols ?? []}
          onChange={(v) => setX({ ...x, protocols: v.length ? v : undefined })} clearable />
        <Stack gap={4}>
          <Text size="sm" fw={500}>{t('balancers')}</Text>
          <SegmentedControl size="xs" value={x.balancers === 'first' ? 'first' : 'all'} onChange={(v) => setX({ ...x, balancers: v === 'first' ? 'first' : undefined })}
            data={[{ value: 'all', label: t('bal_all') }, { value: 'first', label: t('bal_first') }]} />
          <Text size="xs" c="dimmed">{t('balancers_hint')}</Text>
        </Stack>
      </Group>
      <Group grow align="flex-start">
        <Select label={t('group_by')} value={x.group_by || 'subscription'} allowDeselect={false} onChange={(v) => setX({ ...x, group_by: !v || v === 'subscription' ? undefined : v })}
          data={[{ value: 'subscription', label: t('gb_sub') }, { value: 'config', label: t('gb_config') }, { value: 'country', label: t('gb_country') }, { value: 'protocol', label: t('gb_protocol') }, { value: 'host', label: t('gb_host') }]} />
        <TextInput label={t('name_tpl')} description={t('name_tpl_hint')} placeholder="{name}" value={x.name_template ?? ''} onChange={(e) => setX({ ...x, name_template: e.currentTarget.value })} />
      </Group>
      <Group grow align="flex-start">
        <NumberInput label={t('max')} description={t('max_hint')} min={0} value={x.max_configs ?? 0} onChange={(v) => setX({ ...x, max_configs: typeof v === 'number' && v > 0 ? v : undefined })} />
        <Select label={t('refresh')} description=" " data={refreshOptions} value={refresh} onChange={(v) => setRefresh(v ?? '')} allowDeselect={false} />
      </Group>
      <Switch label={t('stubs')} description={t('stubs_hint')} checked={!!x.keep_stubs} onChange={(e) => setX({ ...x, keep_stubs: e.currentTarget.checked || undefined })} />
      <Accordion variant="contained" radius="md">
        <Accordion.Item value="req">
          <Accordion.Control>{t('request')}</Accordion.Control>
          <Accordion.Panel>
            <Stack gap="sm">
              <TextInput label={t('hwid')} description={t('hwid_hint')} placeholder={t('hwid_ph')} value={x.hwid ?? ''} onChange={(e) => setX({ ...x, hwid: e.currentTarget.value.trim() })} />
              <Textarea label={t('headers')} description={t('headers_hint')} autosize minRows={2} maxRows={8} value={headers} onChange={(e) => setHeadersText(e.currentTarget.value)}
                placeholder={'x-device-os: iOS\nx-ver-os: 27.2\nx-device-model: iPhone18,2'} styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 12 } }} />
            </Stack>
          </Accordion.Panel>
        </Accordion.Item>
      </Accordion>
      <Group>
        <Button variant="light" leftSection={<IconEye size={16} />} loading={busy} onClick={runPreview}>{t('preview')}</Button>
        {busy && <Text size="sm" c="dimmed">{t('previewing')}</Text>}
        {preview && !busy && <Text size="sm" fw={500} className="uf-num">{t('preview_sum', preview.kept, preview.total)}</Text>}
      </Group>
      {err && <Alert color="red" icon={<IconAlertCircle size={16} />}>{err}</Alert>}
      {preview && (
        <ScrollArea.Autosize mah={340} type="auto">
          <Table striped highlightOnHover verticalSpacing={4} fz="xs" stickyHeader>
            <Table.Thead>
              <Table.Tr><Table.Th>{t('col_name')}</Table.Th><Table.Th>{t('col_group')}</Table.Th><Table.Th>{t('col_target')}</Table.Th><Table.Th>{t('col_state')}</Table.Th></Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {preview.rows.map((r, i) => (
                <Table.Tr key={r.id || `skip-${i}`} style={r.skip ? { opacity: 0.55 } : undefined}>
                  <Table.Td>
                    <Text size="xs" fw={500}>{r.name}</Text>
                    {r.config && !r.name.includes(r.config) && <Text size="xs" c="dimmed">{r.config}</Text>}
                  </Table.Td>
                  <Table.Td>{r.group}</Table.Td>
                  <Table.Td><Text size="xs" ff="monospace">{r.protocol.toUpperCase()} · {r.endpoint}</Text></Table.Td>
                  <Table.Td><Badge size="xs" variant="light" color={r.skip ? 'gray' : 'teal'}>{t(r.skip ? `s_${r.skip}` as 's_ok' : 's_ok')}</Badge></Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </ScrollArea.Autosize>
      )}
    </Stack>
  );
}
