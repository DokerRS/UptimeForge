import {
  Alert, Anchor, Badge, Button, Card, Checkbox, Code, Drawer, Group, Menu, MultiSelect, NumberInput, Popover, ScrollArea, Select, SimpleGrid,
  SegmentedControl, Skeleton, Stack, Switch, Table, Tabs, TagsInput, Text, Textarea, TextInput, Tooltip, ActionIcon,
} from '@mantine/core';
import {
  IconAlertTriangle, IconDots, IconDownload, IconHelpCircle, IconPlayerPause, IconPlus, IconRefresh, IconSettings, IconTrash, IconWall,
} from '@tabler/icons-react';
import { useMemo, useState } from 'react';
import {
  api, queryClient, useFirewall, useIsAdmin,
  type FirewallSettings, type FwCategory, type FwList, type FwServer, type FwUpdate,
} from '../api';
import { confirmThen } from '../components/guards';
import { Empty } from '../components/Cards';
import { notifyError, notifyOk, PageHeader, QueryError } from '../components/Misc';
import { ago, bytes, num } from '../format';
import { useCommon, useLang, useT } from '../i18n';

const L = {
  ru: {
    fix_title: 'Как подготовить сервер', fix_nonft: 'В агенте нет nft: нужен образ 0.8.2+ (Docker) или пакет nftables на хосте (systemd).',
    fix_noperm: 'nft есть, но у агента нет CAP_NET_ADMIN.', fix_old: 'Агент старше 0.8.2. Обновление от хаба меняет только бинарник: образ и права остаются прежними, контейнер нужно пересоздать.',
    fix_docker: 'В compose агента: образ 0.8.2+, под cap_drop две строки, затем пересоздать:', fix_systemd: 'Drop-in с правом и перезапуск:',
    fix_doc: 'Подробная инструкция: подготовка, проверка, включение, откат',
    title: 'Фаервол', subtitle: 'Централизованные блоклисты для наших серверов: категории адресов обновляются сами, агент держит их в своей таблице nftables (inet uptimeforge_fw) и больше ничего не трогает',
    settings: 'Настройки', update_all: 'Обновить все', add: 'Категория', paused: 'Фаервол на паузе: серверы ничего не получают, таблицы сняты',
    own: 'Наших адресов под защитой: {0}', own_hint: 'Адреса серверов, нод панели и хаба: список, который их накрывает, теряет такую запись целиком',
    // categories
    c_title: 'Категории', c_empty: 'Категорий нет', a_drop: 'Блокировать', a_log: 'Только считать',
    a_hint: 'Только считать: попадания видны в счётчиках, трафик не режется. Удобно, чтобы сначала посмотреть',
    v4: 'IPv4: {0}', v6: 'IPv6: {0}', updated: 'обновлён {0}', never: 'ещё не скачан', next: 'следующее {0}', not_taken: 'Последнее обновление не принято',
    sources: 'Источники', manual: 'вручную', dropped: 'Выброшено при чистке', d_reserved: 'частные/служебные', d_own: 'накрывали наши', d_allowed: 'в allow', d_too_wide: 'слишком широкие', d_excepted: 'в списках-исключениях', ex_src: 'исключение: убрано {0}',
    update: 'Обновить сейчас', force: 'Принять несмотря на скачок', download: 'Скачать список', edit: 'Изменить', del: 'Удалить',
    del_title: 'Удалить категорию?', del_body: 'Категория {0} пропадёт с серверов при следующей отправке.',
    up_taken: '{0}: принято {1}', up_err: '{0}: {1}', up_none: 'Нечего обновлять',
    // servers
    s_title: 'Серверы', s_empty: 'Серверов с агентом нет', s_hint: 'Только наши серверы с агентом. Чекеры волонтёров и прокси-точки фаервол не получают.',
    s_name: 'Сервер', s_state: 'Состояние', s_cats: 'Категории', s_hits: 'Попадания', s_at: 'Отчёт',
    st_off: 'выключен', st_pre082: 'агент < 0.8.2', st_ready: 'готов, выключен', st_ready_th: 'готов, выключен (ядро < 5.16)', st_ready_th_tip: 'Ядро без @ih: сигнатуры ищутся от заголовка TCP/UDP, TCP — только для заголовков 20 и 32 байта', st_noperm: 'нет прав (NET_ADMIN)', st_refused: 'отказ (UF_NO_FIREWALL)', st_wait: 'ждём агента', st_ok: 'применён', st_err: 'ошибка', st_rev: 'откатился', st_old: 'старая версия', st_offline: 'офлайн', st_nonft: 'нет nft', st_unsup: 'агент старый, обновите',
    all_cats: 'все включённые', on: 'Включить', off: 'Выключить', selected: 'Выбрано: {0}', cats_set: 'Категории…',
    hits_drop: 'срезано {0} пак. ({1})', hits_log: 'посчитано {0} пак. ({1})',
    managed: 'из YAML', saved: 'Сохранено',
    // settings drawer
    t_title: 'Настройки фаервола', t_paused: 'Пауза (снять таблицы со всех серверов)', t_every: 'Обновлять списки', t_max: 'Допустимый скачок размера, %',
    t_max_hint: 'Новый список, выросший или усохший сильнее, не принимается (остаётся старый). Принять можно вручную',
    t_allow: 'Никогда не блокировать (allow)', t_allow_hint: 'Адреса и подсети: ваши IP, мониторинг, офис. Хаб добавляется сам',
    t_ports: 'Порты «только считать»', t_ports_hint: 'Попадания на эти порты не режутся, а считаются: 443 не трогаем, чтобы ТСПУ-проверки видели обычный сайт',
    t_confirm: 'Откат, если агент не видит хаб, сек', t_confirm_hint: 'После применения агент проверяет связь с хабом; нет связи столько секунд: таблица снимается',
    // category drawer
    e_new: 'Новая категория', e_edit: 'Категория {0}', e_id: 'ID (имя набора nft)', e_id_hint: 'a-z, 0-9, _; потом не меняется', e_name: 'Название', e_note: 'Описание',
    e_action: 'Действие', e_enabled: 'Включена', e_urls: 'Списки (URL)', e_urls_hint: 'По одному адресу или подсети в строке, комментарии # и ;. FireHOL, Spamhaus, свои',
    e_asns: 'AS-номера', e_asns_hint: 'Все анонсируемые префиксы (RIPEstat).', e_cidrs: 'Подсети вручную', e_cidrs_hint: 'По одной в строке; действуют сразу, без обновления', e_except: 'Исключения (URL списков)', e_except_hint: 'Сети из этих списков вычёркиваются из скачанных (префикс целиком). Например VK-список C24Be, чтобы не задеть VK Cloud',
    e_from: 'Из шаблона', e_from_hint: 'Готовые категории: abuse (FireHOL, Spamhaus), госсети РФ и сканеры (traffic-guard, «Скипа», Censys), своя',
    all_ports: 'И на портах «только считать» (443)', all_ports_hint: 'Для сканеров и госсетей: их пробы на 443 должны упираться в drop, а не в сайт. Такие правила идут раньше остальных', all_ports_badge: 'и на 443',
    note_abuse: 'FireHOL level 1 + Spamhaus DROP: угнанные и преступные сети', note_gov: 'Госорганы и аффилированные сети РФ: traffic-guard-lists и C24Be/AS_Network_List (RIPE по именам госсетей), без сетей VK из C24Be', note_scanners_world: 'OpenFilters/internet-scanners: 70+ сервисов массового сканирования (Shodan, BinaryEdge, Censys, Shadowserver…)', note_scanners: 'Сканеры: antiscanner из traffic-guard, «Скипа» CyberOK (госсканер), Censys по AS', note_custom: 'Подсети вручную', note_vk_out: 'Исходящие в сети VK (VK-список C24Be): MAX и приложения VK на телефонах клиентов не достучатся до VK через сервер', note_torrent: 'BitTorrent по содержимому пакетов: рукопожатие пиров (TCP и uTP), DHT, UDP- и HTTP-трекеры. Шифрованный обмен с пирами не виден, поиск пиров виден', note_smtp: 'Исходящая почта на порт 25: спам от клиентов — частая причина абуз-тикетов', note_ioc: 'Исходящие на известную инфраструктуру малвари: пул прокси-SDK PacketSDK/IPIDEA; добавляйте свои адреса',
    dir_in: 'вход', dir_out: 'выход', dir_both: 'вход и выход', dir_hint_in: 'Входящие: по адресу источника', dir_hint_out: 'Исходящие с сервера и его контейнеров: по адресу назначения', dir_hint_both: 'В обе стороны',
    ports_badge: 'порты {0}', any_badge: 'все адреса', match_badge: 'сигнатуры {0}',
    e_dir: 'Направление', e_dir_hint: 'Вход режет тех, кто стучится на сервер. Выход режет то, что сервер (и Xray с клиентским трафиком) отправляет наружу. Хаб и allow-список не режутся ни в одну сторону',
    e_ports: 'Порты назначения', e_ports_hint: 'Только эти порты (TCP и UDP). Без списков адресов закрывает порты для всех — только на выход',
    e_match: 'Сигнатуры', e_match_hint: 'Распознавание протокола по началу пакета вместо адресов. Списки и порты тогда не нужны', e_match_none: 'нет',
    hits_out_drop: 'на выходе срезано {0} пак. ({1})', hits_out_log: 'на выходе посчитано {0} пак. ({1})',
    days: '{0} д', hours: '{0} ч',
  },
  en: {
    fix_title: 'Getting the server ready', fix_nonft: 'The agent has no nft: it needs image 0.8.2+ (Docker) or the nftables package on the host (systemd).',
    fix_noperm: 'nft is there, but the agent has no CAP_NET_ADMIN.', fix_old: 'The agent is older than 0.8.2. The hub\'s update replaces only the binary: the image and privileges stay, so the container has to be recreated.',
    fix_docker: 'In the agent\'s compose: image 0.8.2+, two lines under cap_drop, then recreate it:', fix_systemd: 'A drop-in with the privilege, and a restart:',
    fix_doc: 'Full guide: getting ready, checking, turning on, rolling back',
    title: 'Firewall', subtitle: 'Central blocklists for our servers: categories of addresses update themselves, the agent keeps them in its own nftables table (inet uptimeforge_fw) and touches nothing else',
    settings: 'Settings', update_all: 'Update all', add: 'Category', paused: 'The firewall is paused: servers get nothing, the tables are removed',
    own: 'Our addresses protected: {0}', own_hint: 'Server, panel node and hub addresses: a list entry covering one of them is dropped whole',
    c_title: 'Categories', c_empty: 'No categories', a_drop: 'Block', a_log: 'Count only',
    a_hint: 'Count only: hits show in the counters, traffic is not cut. Good for a look first',
    v4: 'IPv4: {0}', v6: 'IPv6: {0}', updated: 'updated {0}', never: 'not fetched yet', next: 'next {0}', not_taken: 'The last update was not taken',
    sources: 'Sources', manual: 'by hand', dropped: 'Dropped by cleaning', d_reserved: 'private/reserved', d_own: 'covered ours', d_allowed: 'in allow', d_too_wide: 'too wide', d_excepted: 'in exception lists', ex_src: 'exception: took out {0}',
    update: 'Update now', force: 'Take it despite the jump', download: 'Download list', edit: 'Edit', del: 'Delete',
    del_title: 'Delete the category?', del_body: 'Category {0} leaves the servers on the next push.',
    up_taken: '{0}: took {1}', up_err: '{0}: {1}', up_none: 'Nothing to update',
    s_title: 'Servers', s_empty: 'No servers with an agent', s_hint: 'Only our servers with an agent. Volunteer checkers and proxy probes never get the firewall.',
    s_name: 'Server', s_state: 'State', s_cats: 'Categories', s_hits: 'Hits', s_at: 'Report',
    st_off: 'off', st_pre082: 'agent < 0.8.2', st_ready: 'ready, off', st_ready_th: 'ready, off (kernel < 5.16)', st_ready_th_tip: 'No @ih in this kernel: signatures are found from the TCP/UDP header, TCP only for 20- and 32-byte headers', st_noperm: 'no permission (NET_ADMIN)', st_refused: 'refused (UF_NO_FIREWALL)', st_wait: 'waiting for the agent', st_ok: 'applied', st_err: 'error', st_rev: 'rolled back', st_old: 'old version', st_offline: 'offline', st_nonft: 'no nft', st_unsup: 'old agent, update it',
    all_cats: 'every enabled', on: 'Turn on', off: 'Turn off', selected: 'Selected: {0}', cats_set: 'Categories…',
    hits_drop: 'dropped {0} pkts ({1})', hits_log: 'counted {0} pkts ({1})',
    managed: 'from YAML', saved: 'Saved',
    t_title: 'Firewall settings', t_paused: 'Pause (remove the tables everywhere)', t_every: 'Update lists', t_max: 'Allowed size jump, %',
    t_max_hint: 'A new list that grew or shrank more is not taken (the old one stays). It can be taken by hand',
    t_allow: 'Never block (allow)', t_allow_hint: 'Addresses and subnets: your IPs, monitoring, office. The hub is added by itself',
    t_ports: 'Count-only ports', t_ports_hint: 'Hits on these ports are counted, not cut: 443 is left alone so DPI probes see a plain site',
    t_confirm: 'Roll back if the agent loses the hub, s', t_confirm_hint: 'After applying, the agent checks it still reaches the hub; if not for this long, the table goes',
    e_new: 'New category', e_edit: 'Category {0}', e_id: 'ID (nft set name)', e_id_hint: 'a-z, 0-9, _; fixed afterwards', e_name: 'Name', e_note: 'Description',
    e_action: 'Action', e_enabled: 'Enabled', e_urls: 'Lists (URLs)', e_urls_hint: 'One address or subnet a line, # and ; comments. FireHOL, Spamhaus, your own',
    e_asns: 'AS numbers', e_asns_hint: 'Every announced prefix (RIPEstat).', e_cidrs: 'Subnets by hand', e_cidrs_hint: 'One a line; in force at once, no update needed', e_except: 'Exceptions (list URLs)', e_except_hint: 'Networks in these lists are taken out of the fetched ones (whole prefixes). E.g. C24Be\'s VK list, so VK Cloud is not hit',
    e_from: 'From a template', e_from_hint: 'Ready categories: abuse (FireHOL, Spamhaus), Russian government networks and scanners (traffic-guard, Skipa, Censys), custom',
    all_ports: 'Also on the count-only ports (443)', all_ports_hint: 'For scanners and government networks: their probes on 443 should hit a drop, not the site. These rules go before the others', all_ports_badge: 'also on 443',
    note_abuse: 'FireHOL level 1 + Spamhaus DROP: hijacked and criminal networks', note_gov: 'Russian government and affiliated networks: traffic-guard-lists and C24Be/AS_Network_List (RIPE by government netnames), without C24Be\'s VK networks', note_scanners_world: 'OpenFilters/internet-scanners: 70+ internet-wide scanning services (Shodan, BinaryEdge, Censys, Shadowserver…)', note_scanners: 'Scanners: traffic-guard antiscanner, CyberOK Skipa (the state-run scanner), Censys by AS', note_custom: 'Prefixes by hand', note_vk_out: 'Outgoing to VK networks (C24Be\'s VK list): MAX and VK apps on clients\' phones cannot reach VK through the server', note_torrent: 'BitTorrent by payload: peer handshake (TCP and uTP), DHT, UDP and HTTP trackers. Encrypted peer traffic is not seen, finding peers is', note_smtp: 'Outgoing mail on port 25: spam from clients is the usual abuse ticket', note_ioc: 'Outgoing to known malware infrastructure: the PacketSDK/IPIDEA proxy SDK pool; add your own',
    dir_in: 'in', dir_out: 'out', dir_both: 'in and out', dir_hint_in: 'Incoming: by source address', dir_hint_out: 'Outgoing from the server and its containers: by destination address', dir_hint_both: 'Both ways',
    ports_badge: 'ports {0}', any_badge: 'every address', match_badge: 'signatures {0}',
    e_dir: 'Direction', e_dir_hint: 'In cuts who knocks on the server. Out cuts what the server (and Xray with client traffic) sends out. The hub and the allow list are never cut either way',
    e_ports: 'Destination ports', e_ports_hint: 'Only these ports (TCP and UDP). With no address list it closes them for everyone: outgoing only',
    e_match: 'Signatures', e_match_hint: 'Tells the protocol by the start of the packet instead of addresses. No lists or ports then', e_match_none: 'none',
    hits_out_drop: 'dropped out {0} pkts ({1})', hits_out_log: 'counted out {0} pkts ({1})',
    days: '{0} d', hours: '{0} h',
  },
};

const EVERY = ['1h', '6h', '12h', '24h', '72h', '168h'];
const shortDur = (d?: string) => (d ? d.replace(/([hm])0s$/, '$1').replace(/h0m$/, 'h') : d);
const lines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean);

type T = (k: keyof typeof L.ru, ...a: (string | number)[]) => string;

function everyLabel(t: T, v: string) {
  const h = parseInt(v, 10);
  return h % 24 === 0 ? t('days', h / 24) : t('hours', h);
}

async function saveSettings(s: FirewallSettings, t: T) {
  try {
    await api('PUT', '/api/v1/firewall/settings', s);
    notifyOk(t('saved'));
    await queryClient.invalidateQueries({ queryKey: ['firewall'] });
    return true;
  } catch (e) {
    notifyError(e);
    return false;
  }
}

export default function Firewall() {
  const t = useT(L) as T;
  const c = useCommon();
  const { lang } = useLang();
  const admin = useIsAdmin();
  const q = useFirewall();
  const [busy, setBusy] = useState<string | null>(null);
  const [settings, setSettings] = useState({ open: false, key: 0 });
  const [edit, setEdit] = useState<{ open: boolean; cat: FwCategory | null; key: number }>({ open: false, cat: null, key: 0 });
  const [sel, setSel] = useState<string[]>([]);

  const v = q.data;
  const cats = v?.settings.categories ?? [];
  const servers = useMemo(() => v?.servers ?? [], [v]);

  const update = async (ids: string[], force = false) => {
    setBusy(ids.join(',') || '*');
    try {
      const r = await api<{ updates: FwUpdate[] | null }>('POST', '/api/v1/firewall/update', { ids, force });
      const ups = r.updates ?? [];
      if (!ups.length) notifyOk(t('up_none'));
      for (const u of ups) {
        if (u.taken) notifyOk(t('up_taken', u.category, num(u.count)));
        else notifyError(new Error(t('up_err', u.category, u.error ?? '')));
      }
    } catch (e) {
      notifyError(e);
    } finally {
      setBusy(null);
      queryClient.invalidateQueries({ queryKey: ['firewall'] });
    }
  };

  const putCategory = async (cat: FwCategory, replaceId?: string) => {
    if (!v) return false;
    const list = replaceId ? cats.map((x) => (x.id === replaceId ? cat : x)) : [...cats, cat];
    return saveSettings({ ...v.settings, categories: list }, t);
  };

  const delCategory = (cat: FwCategory) => confirmThen({
    title: t('del_title'), body: t('del_body', cat.name || cat.id), confirm: t('del'), cancel: c('cancel'),
    onConfirm: () => v && saveSettings({ ...v.settings, categories: cats.filter((x) => x.id !== cat.id) }, t),
  });

  const setServers = async (ids: string[], enabled: boolean, categories?: string[]) => {
    try {
      await api('POST', '/api/v1/firewall/servers', { ids, enabled, ...(categories ? { categories } : {}) });
      notifyOk(t('saved'));
      setSel([]);
    } catch (e) {
      notifyError(e);
    } finally {
      queryClient.invalidateQueries({ queryKey: ['firewall'] });
    }
  };

  if (q.error) return <QueryError error={q.error} onRetry={() => q.refetch()} />;
  if (!v) return <Skeleton h={300} />;

  const usable = servers.filter((s) => !s.managed);
  const allSel = usable.length > 0 && usable.every((s) => sel.includes(s.id));

  return (
    <>
      <PageHeader title={t('title')} subtitle={t('subtitle')} right={admin && (
        <Group gap="xs">
          <Button variant="default" leftSection={<IconSettings size={16} />} onClick={() => setSettings({ open: true, key: settings.key + 1 })}>{t('settings')}</Button>
          <Button variant="default" leftSection={<IconRefresh size={16} />} loading={busy === '*'} disabled={!!busy && busy !== '*'}
            onClick={() => update(cats.filter((x) => x.enabled).map((x) => x.id))}>{t('update_all')}</Button>
          <Button leftSection={<IconPlus size={16} />} onClick={() => setEdit({ open: true, cat: null, key: edit.key + 1 })}>{t('add')}</Button>
        </Group>
      )} />
      {v.settings.paused && <Alert color="yellow" mb="md" icon={<IconPlayerPause size={16} />}>{t('paused')}</Alert>}
      <Tooltip label={t('own_hint')} multiline w={320}><Text size="sm" c="dimmed" mb="sm" w="fit-content">{t('own', v.own_count)}</Text></Tooltip>

      <Text fw={650} mb="xs">{t('c_title')}</Text>
      {!cats.length ? <Empty icon={IconWall} title={t('c_empty')} /> : (
        <SimpleGrid cols={{ base: 1, md: 2 }} mb="xl">
          {cats.map((cat) => (
            <CategoryCard key={cat.id} cat={cat} list={v.lists[cat.id]} stockNote={v.defaults.find((d) => d.id === cat.id)?.note} admin={admin} lang={lang} t={t}
              busy={busy === cat.id} disabled={!!busy && busy !== cat.id}
              onToggle={(on) => putCategory({ ...cat, enabled: on }, cat.id)}
              onAction={(a) => putCategory({ ...cat, action: a }, cat.id)}
              onUpdate={(force) => update([cat.id], force)}
              onEdit={() => setEdit({ open: true, cat, key: edit.key + 1 })}
              onDelete={() => delCategory(cat)} />
          ))}
        </SimpleGrid>
      )}

      <Group justify="space-between" mb="xs" wrap="wrap">
        <Stack gap={0}>
          <Text fw={650}>{t('s_title')}</Text>
          <Text size="xs" c="dimmed">{t('s_hint')}</Text>
        </Stack>
        {admin && sel.length > 0 && (
          <Group gap={6}>
            <Text size="sm" c="dimmed">{t('selected', sel.length)}</Text>
            <Button size="xs" variant="light" onClick={() => setServers(sel, true)}>{t('on')}</Button>
            <Button size="xs" variant="light" color="gray" onClick={() => setServers(sel, false)}>{t('off')}</Button>
            <Menu>
              <Menu.Target><Button size="xs" variant="light">{t('cats_set')}</Button></Menu.Target>
              <Menu.Dropdown>
                <Menu.Item onClick={() => setServers(sel, true, [])}>{t('all_cats')}</Menu.Item>
                {cats.map((x) => <Menu.Item key={x.id} onClick={() => setServers(sel, true, [x.id])}>{x.name || x.id}</Menu.Item>)}
              </Menu.Dropdown>
            </Menu>
          </Group>
        )}
      </Group>
      {!servers.length ? <Empty icon={IconWall} title={t('s_empty')} /> : (
        <Card padding={0}>
          <ScrollArea>
            <Table highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  {admin && <Table.Th w={36}><Checkbox checked={allSel} indeterminate={!allSel && sel.length > 0} onChange={() => setSel(allSel ? [] : usable.map((s) => s.id))} aria-label="all" /></Table.Th>}
                  <Table.Th>{t('s_name')}</Table.Th>
                  <Table.Th>{t('s_state')}</Table.Th>
                  <Table.Th>{t('s_cats')}</Table.Th>
                  <Table.Th>{t('s_hits')}</Table.Th>
                  <Table.Th>{t('s_at')}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {servers.map((s) => (
                  <ServerRow key={s.id} s={s} admin={admin} t={t} lang={lang} cats={cats} sel={sel.includes(s.id)}
                    onSel={() => setSel(sel.includes(s.id) ? sel.filter((x) => x !== s.id) : [...sel, s.id])}
                    onToggle={(on) => setServers([s.id], on)}
                    onCats={(ids) => setServers([s.id], !!s.config?.enabled, ids)} />
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        </Card>
      )}

      <SettingsDrawer key={`s${settings.key}`} open={settings.open} onClose={() => setSettings({ ...settings, open: false })} v={v.settings} portsDef={v.log_only_default} t={t} c={c} />
      <CategoryDrawer key={`c${edit.key}`} open={edit.open} cat={edit.cat} defaults={v.defaults.filter((d) => !cats.some((x) => x.id === d.id))}
        taken={cats.map((x) => x.id)} onClose={() => setEdit({ ...edit, open: false })} t={t} c={c}
        onSave={async (cat) => { if (await putCategory(cat, edit.cat?.id)) setEdit({ ...edit, open: false }); }} />
    </>
  );
}

function CategoryCard({ cat, list, stockNote, admin, lang, t, busy, disabled, onToggle, onAction, onUpdate, onEdit, onDelete }: {
  cat: FwCategory; list?: FwList; stockNote?: string; admin: boolean; lang: 'ru' | 'en'; t: T; busy: boolean; disabled: boolean;
  onToggle: (on: boolean) => void; onAction: (a: 'drop' | 'log') => void; onUpdate: (force: boolean) => void; onEdit: () => void; onDelete: () => void;
}) {
  const d = list?.dropped ?? {};
  const dropped = (d.reserved ?? 0) + (d.own ?? 0) + (d.allowed ?? 0) + (d.too_wide ?? 0) + (d.excepted ?? 0);
  const fetchable = (cat.urls?.length ?? 0) + (cat.asns?.length ?? 0) > 0;
  return (
    <Card withBorder padding="md" opacity={cat.enabled ? 1 : 0.75}>
      <Stack gap={8}>
        <Group justify="space-between" wrap="nowrap" align="flex-start">
          <Stack gap={2} style={{ minWidth: 0 }}>
            <Group gap={6}>
              <Text fw={650}>{cat.name || cat.id}</Text>
              <Badge size="xs" variant="light" color="gray">{cat.id}</Badge>
            </Group>
            {cat.note && <Text size="xs" c="dimmed">{cat.note === stockNote ? t(`note_${cat.id}` as 'note_gov') : cat.note}</Text>}
          </Stack>
          <Group gap={6} wrap="nowrap">
            <Switch checked={cat.enabled} disabled={!admin} onChange={(e) => onToggle(e.currentTarget.checked)} aria-label={cat.id} />
            {admin && (
              <Menu position="bottom-end">
                <Menu.Target><ActionIcon variant="subtle" color="gray" aria-label="menu"><IconDots size={16} /></ActionIcon></Menu.Target>
                <Menu.Dropdown>
                  <Menu.Item onClick={onEdit}>{t('edit')}</Menu.Item>
                  {fetchable && <Menu.Item leftSection={<IconRefresh size={14} />} disabled={disabled} onClick={() => onUpdate(false)}>{t('update')}</Menu.Item>}
                  {list?.error && fetchable && <Menu.Item leftSection={<IconAlertTriangle size={14} />} disabled={disabled} onClick={() => onUpdate(true)}>{t('force')}</Menu.Item>}
                  {(list?.v4 || list?.v6) ? <Menu.Item leftSection={<IconDownload size={14} />} component="a" href={`/api/v1/firewall/lists/${cat.id}`}>{t('download')}</Menu.Item> : null}
                  <Menu.Divider />
                  <Menu.Item color="red" leftSection={<IconTrash size={14} />} onClick={onDelete}>{t('del')}</Menu.Item>
                </Menu.Dropdown>
              </Menu>
            )}
          </Group>
        </Group>
        <Group gap="xs" wrap="wrap">
          <Tooltip label={t('a_hint')} multiline w={280}>
            <Select size="xs" w={150} data={[{ value: 'drop', label: t('a_drop') }, { value: 'log', label: t('a_log') }]} value={cat.action}
              disabled={!admin} allowDeselect={false} onChange={(a) => a && onAction(a as 'drop' | 'log')} />
          </Tooltip>
          {(() => { const dir = cat.dir || 'in'; return (
            <Tooltip label={t(`dir_hint_${dir}` as 'dir_hint_in')}><Badge variant="light" color={dir === 'in' ? 'gray' : dir === 'out' ? 'violet' : 'grape'}>{t(`dir_${dir}` as 'dir_in')}</Badge></Tooltip>
          ); })()}
          {cat.all_ports && (cat.dir || 'in') !== 'out' && <Tooltip label={t('all_ports_hint')} multiline w={300}><Badge variant="light" color="red">{t('all_ports_badge')}</Badge></Tooltip>}
          {!!cat.ports?.length && <Badge variant="light" color="orange">{t('ports_badge', cat.ports.join(', '))}</Badge>}
          {cat.match ? <Badge variant="light" color="teal">{t('match_badge', cat.match)}</Badge>
            : !(cat.urls?.length || cat.asns?.length || cat.cidrs?.length) && cat.ports?.length ? <Badge variant="light" color="orange">{t('any_badge')}</Badge>
            : <>
              <Badge variant="light">{t('v4', num(list?.v4 ?? 0))}</Badge>
              {(list?.v6 ?? 0) > 0 && <Badge variant="light">{t('v6', num(list!.v6))}</Badge>}
            </>}
          {busy && <Badge variant="light" color="blue">…</Badge>}
        </Group>
        {fetchable && (
          <Text size="xs" c="dimmed">
            {list?.updated ? t('updated', ago(list.updated, lang)) : t('never')}
            {list?.next && cat.enabled ? ` · ${t('next', ago(list.next, lang))}` : ''}
          </Text>
        )}
        {list?.error && <Alert color="orange" p={6} icon={<IconAlertTriangle size={14} />}><Text size="xs" fw={600}>{t('not_taken')}</Text><Text size="xs">{list.error}</Text></Alert>}
        {!!list?.sources?.length && (
          <Stack gap={2}>
            <Text size="xs" fw={600}>{t('sources')}</Text>
            {list.sources.map((s) => (
              <Group key={s.source} gap={6} wrap="nowrap">
                <Badge size="xs" variant="dot" color={s.error ? 'red' : s.except ? 'gray' : 'green'} style={{ flexShrink: 0, overflow: 'visible' }}>{s.except ? '−' : ''}{num(s.count)}</Badge>
                <Text size="xs" c={s.error ? 'red' : 'dimmed'} truncate="end" style={{ minWidth: 0 }} title={s.source}>
                  {s.except && !s.error ? `${t('ex_src', num(s.dropped ?? 0))} · ` : ''}{s.source === 'manual' ? t('manual') : s.source}{s.error ? `: ${s.error}` : ''}
                </Text>
              </Group>
            ))}
          </Stack>
        )}
        {dropped > 0 && (
          <Text size="xs" c="dimmed">
            {t('dropped')}: {[['reserved', d.reserved], ['own', d.own], ['allowed', d.allowed], ['too_wide', d.too_wide], ['excepted', d.excepted]]
              .filter(([, n]) => n).map(([k, n]) => `${t(`d_${k}` as 'd_own')} ${n}`).join(', ')}
          </Text>
        )}
      </Stack>
    </Card>
  );
}

function ServerRow({ s, admin, t, lang, cats, sel, onSel, onToggle, onCats }: {
  s: FwServer; admin: boolean; t: T; lang: 'ru' | 'en'; cats: FwCategory[]; sel: boolean;
  onSel: () => void; onToggle: (on: boolean) => void; onCats: (ids: string[]) => void;
}) {
  const on = !!s.config?.enabled;
  const st = s.state?.status;
  let state: { label: string; color: string; tip?: string };
  const ready = s.state?.ready;
  let fix: FixKind | undefined;
  if (on && s.state?.unsupported) fix = 'old';
  else if (ready === 'no nft') fix = 'nonft';
  else if (ready === 'no permission') fix = 'noperm';
  else if (s.online && !ready && !st?.applied) fix = 'old';
  if (on && s.state?.unsupported) state = { label: t('st_unsup'), color: 'yellow' };
  else if (ready === 'no nft') state = { label: t('st_nonft'), color: on ? 'orange' : 'gray' };
  else if (ready === 'no permission') state = { label: t('st_noperm'), color: on ? 'orange' : 'gray' };
  else if (ready === 'refused') state = { label: t('st_refused'), color: 'gray' };
  else if (ready?.startsWith('error')) state = { label: t('st_err'), color: on ? 'orange' : 'gray', tip: ready };
  else if (st?.reverted) state = { label: t('st_rev'), color: 'red', tip: st.reverted };
  else if (st?.error) state = { label: /nft/.test(st.error) && /not found|no such|executable/.test(st.error) ? t('st_nonft') : t('st_err'), color: 'orange', tip: st.error };
  else if (!on && st?.applied) state = { label: t('st_old'), color: 'yellow' };
  else if (!on && ready === 'ok') state = { label: t('st_ready'), color: 'teal' };
  else if (!on && ready === 'ok-th') state = { label: t('st_ready_th'), color: 'teal', tip: t('st_ready_th_tip') };
  else if (!on) state = { label: fix === 'old' ? t('st_pre082') : t('st_off'), color: 'gray' };
  else if (!s.online) state = { label: t('st_offline'), color: 'gray' };
  else if (st?.applied && st.version === s.state?.want) state = { label: t('st_ok'), color: 'green' };
  else if (st?.applied) state = { label: t('st_old'), color: 'yellow' };
  else state = { label: t('st_wait'), color: 'blue' };
  const drop = (st?.counters ?? []).reduce((a, x) => ({ p: a.p + x.packets, b: a.b + x.bytes }), { p: 0, b: 0 });
  const log = (st?.counters ?? []).reduce((a, x) => ({ p: a.p + x.log_packets, b: a.b + x.log_bytes }), { p: 0, b: 0 });
  const odrop = (st?.counters ?? []).reduce((a, x) => ({ p: a.p + (x.out_packets ?? 0), b: a.b + (x.out_bytes ?? 0) }), { p: 0, b: 0 });
  const olog = (st?.counters ?? []).reduce((a, x) => ({ p: a.p + (x.out_log_packets ?? 0), b: a.b + (x.out_log_bytes ?? 0) }), { p: 0, b: 0 });
  const taken = s.config?.categories ?? [];
  return (
    <Table.Tr>
      {admin && <Table.Td><Checkbox checked={sel} disabled={s.managed} onChange={onSel} aria-label={s.id} /></Table.Td>}
      <Table.Td>
        <Group gap={6} wrap="nowrap">
          <Switch size="xs" checked={on} disabled={!admin || s.managed} onChange={(e) => onToggle(e.currentTarget.checked)} aria-label={s.name} />
          <Stack gap={0}>
            <Text size="sm" fw={550} style={{ whiteSpace: 'nowrap' }}>{s.name || s.id}</Text>
            <Text size="xs" c="dimmed">{[s.region, s.managed ? t('managed') : ''].filter(Boolean).join(' · ')}</Text>
          </Stack>
        </Group>
      </Table.Td>
      <Table.Td miw={200}>
        <Group gap={4} wrap="nowrap">
          <Tooltip label={state.tip} disabled={!state.tip} multiline w={320}><Badge variant="light" color={state.color} style={{ overflow: 'visible', flexShrink: 0 }}>{state.label}</Badge></Tooltip>
          {fix && <FixHint kind={fix} t={t} lang={lang} />}
        </Group>
      </Table.Td>
      <Table.Td miw={180}>
        {admin && !s.managed ? (
          <MultiSelect size="xs" placeholder={taken.length ? undefined : t('all_cats')} data={cats.map((x) => ({ value: x.id, label: x.name || x.id }))}
            value={taken} onChange={onCats} clearable />
        ) : <Text size="xs">{taken.length ? taken.join(', ') : t('all_cats')}</Text>}
      </Table.Td>
      <Table.Td style={{ whiteSpace: 'nowrap' }}>
        <Stack gap={0}>
          {drop.p > 0 && <Text size="xs">{t('hits_drop', num(drop.p), bytes(drop.b, 1))}</Text>}
          {log.p > 0 && <Text size="xs" c="dimmed">{t('hits_log', num(log.p), bytes(log.b, 1))}</Text>}
          {odrop.p > 0 && <Text size="xs">{t('hits_out_drop', num(odrop.p), bytes(odrop.b, 1))}</Text>}
          {olog.p > 0 && <Text size="xs" c="dimmed">{t('hits_out_log', num(olog.p), bytes(olog.b, 1))}</Text>}
          {!drop.p && !log.p && <Text size="xs" c="dimmed">—</Text>}
        </Stack>
      </Table.Td>
      <Table.Td style={{ whiteSpace: 'nowrap' }}><Text size="xs" c="dimmed">{s.state?.at ? ago(s.state.at, lang) : '—'}</Text></Table.Td>
    </Table.Tr>
  );
}

type FixKind = 'nonft' | 'noperm' | 'old';

const FIX_DOCKER = `image: intoxxx/uptimeforge-agent:0.8.2
cap_drop: [ALL]
user: "0:0"
cap_add: [NET_ADMIN, DAC_OVERRIDE]

docker compose pull && docker compose up -d`;

const FIX_SYSTEMD = `apt-get install -y nftables
d=/etc/systemd/system/uptimeforge-agent.service.d
mkdir -p $d && cat > $d/10-firewall.conf <<'EOF'
[Service]
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
EOF
systemctl daemon-reload
systemctl restart uptimeforge-agent`;

const FW_DOC = 'https://github.com/wh3r3ar3you/UptimeForge/blob/main/docs/firewall';

// FixHint says, next to a server's state, what it takes to get it ready.
function FixHint({ kind, t, lang }: { kind: FixKind; t: T; lang: 'ru' | 'en' }) {
  return (
    <Popover width={500} position="bottom-start" withArrow shadow="md">
      <Popover.Target>
        <ActionIcon variant="subtle" color="gray" size="sm" aria-label={t('fix_title')}><IconHelpCircle size={16} /></ActionIcon>
      </Popover.Target>
      <Popover.Dropdown>
        <Stack gap="xs">
          <Text size="sm" fw={600}>{t('fix_title')}</Text>
          <Text size="xs">{t(`fix_${kind}` as 'fix_old')}</Text>
          <Tabs defaultValue="docker">
            <Tabs.List><Tabs.Tab value="docker">Docker</Tabs.Tab><Tabs.Tab value="systemd">systemd</Tabs.Tab></Tabs.List>
            <Tabs.Panel value="docker" pt="xs"><Text size="xs" mb={4}>{t('fix_docker')}</Text><Code block>{FIX_DOCKER}</Code></Tabs.Panel>
            <Tabs.Panel value="systemd" pt="xs"><Text size="xs" mb={4}>{t('fix_systemd')}</Text><Code block>{FIX_SYSTEMD}</Code></Tabs.Panel>
          </Tabs>
          <Anchor size="xs" href={FW_DOC + (lang === 'ru' ? '.ru.md' : '.md')} target="_blank" rel="noreferrer">{t('fix_doc')}</Anchor>
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}

function SettingsDrawer({ open, onClose, v, portsDef, t, c }: {
  open: boolean; onClose: () => void; v: FirewallSettings; portsDef: number[]; t: T; c: (k: 'save' | 'cancel') => string;
}) {
  const [s, setS] = useState<FirewallSettings>(v);
  const [saving, setSaving] = useState(false);
  const every = shortDur(s.every) || '24h';
  const ports = s.log_only_ports ?? portsDef;
  return (
    <Drawer opened={open} onClose={onClose} title={<Text fw={650}>{t('t_title')}</Text>} position="right" size="md">
      <Stack>
        <Switch label={t('t_paused')} checked={!!s.paused} onChange={(e) => setS({ ...s, paused: e.currentTarget.checked })} />
        <Select label={t('t_every')} data={[...new Set([...EVERY, every])].map((x) => ({ value: x, label: everyLabel(t, x) }))} value={every}
          allowDeselect={false} onChange={(x) => setS({ ...s, every: x && x !== '24h' ? x : undefined })} />
        <NumberInput label={t('t_max')} description={t('t_max_hint')} min={5} max={1000} value={Math.round((s.max_change || 0.5) * 100)}
          onChange={(x) => setS({ ...s, max_change: typeof x === 'number' ? x / 100 : undefined })} />
        <Textarea label={t('t_allow')} description={t('t_allow_hint')} autosize minRows={3} value={(s.allow ?? []).join('\n')}
          onChange={(e) => setS({ ...s, allow: lines(e.currentTarget.value) })} />
        <TagsInput label={t('t_ports')} description={t('t_ports_hint')} value={ports.map(String)}
          onChange={(x) => setS({ ...s, log_only_ports: x.map((p) => parseInt(p, 10)).filter((p) => p > 0 && p < 65536) })} />
        <NumberInput label={t('t_confirm')} description={t('t_confirm_hint')} min={15} max={600} value={s.confirm_seconds || 60}
          onChange={(x) => setS({ ...s, confirm_seconds: typeof x === 'number' && x !== 60 ? x : undefined })} />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>{c('cancel')}</Button>
          <Button loading={saving} onClick={async () => { setSaving(true); const ok = await saveSettings(s, t); setSaving(false); if (ok) onClose(); }}>{c('save')}</Button>
        </Group>
      </Stack>
    </Drawer>
  );
}

const blank: FwCategory = { id: '', name: '', enabled: false, action: 'log' };

function CategoryDrawer({ open, cat, defaults, taken, onClose, onSave, t, c }: {
  open: boolean; cat: FwCategory | null; defaults: FwCategory[]; taken: string[]; onClose: () => void;
  onSave: (c: FwCategory) => Promise<void>; t: T; c: (k: 'save' | 'cancel') => string;
}) {
  const [f, setF] = useState<FwCategory>(cat ?? blank);
  const [text, setText] = useState({ urls: (cat?.urls ?? []).join('\n'), asns: (cat?.asns ?? []).join('\n'), cidrs: (cat?.cidrs ?? []).join('\n'), except: (cat?.except ?? []).join('\n') });
  const [saving, setSaving] = useState(false);
  const idBad = !cat && (!/^[a-z0-9_]{1,24}$/.test(f.id) || taken.includes(f.id));
  const pick = (id: string | null) => {
    const d = defaults.find((x) => x.id === id);
    if (!d) return;
    setF(d);
    setText({ urls: (d.urls ?? []).join('\n'), asns: (d.asns ?? []).join('\n'), cidrs: (d.cidrs ?? []).join('\n'), except: (d.except ?? []).join('\n') });
  };
  return (
    <Drawer opened={open} onClose={onClose} title={<Text fw={650}>{cat ? t('e_edit', cat.name || cat.id) : t('e_new')}</Text>} position="right" size="lg">
      <Stack>
        {!cat && defaults.length > 0 && (
          <Select label={t('e_from')} description={t('e_from_hint')} data={defaults.map((d) => ({ value: d.id, label: d.name }))} onChange={pick} clearable />
        )}
        <Group grow>
          <TextInput label={t('e_id')} description={t('e_id_hint')} value={f.id} disabled={!!cat} error={f.id && idBad}
            onChange={(e) => setF({ ...f, id: e.currentTarget.value.toLowerCase() })} />
          <TextInput label={t('e_name')} value={f.name} onChange={(e) => setF({ ...f, name: e.currentTarget.value })} />
        </Group>
        <TextInput label={t('e_note')} value={f.note ?? ''} onChange={(e) => setF({ ...f, note: e.currentTarget.value || undefined })} />
        <Group>
          <Select label={t('e_action')} description={t('a_hint')} w={260} data={[{ value: 'drop', label: t('a_drop') }, { value: 'log', label: t('a_log') }]}
            value={f.action} allowDeselect={false} onChange={(a) => a && setF({ ...f, action: a as 'drop' | 'log' })} />
          <Switch label={t('e_enabled')} checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.currentTarget.checked })} mt="lg" />
        </Group>
        <Stack gap={4}>
          <Text size="sm" fw={500}>{t('e_dir')}</Text>
          <Text size="xs" c="dimmed">{t('e_dir_hint')}</Text>
          <SegmentedControl value={f.dir || 'in'} onChange={(v) => setF({ ...f, dir: v === 'in' ? undefined : v as 'out' | 'both' })}
            data={(['in', 'out', 'both'] as const).map((v) => ({ value: v, label: t(`dir_${v}` as 'dir_in') }))} />
        </Stack>
        {(f.dir || 'in') !== 'out' && (
          <Switch label={t('all_ports')} description={t('all_ports_hint')} checked={!!f.all_ports} onChange={(e) => setF({ ...f, all_ports: e.currentTarget.checked || undefined })} />
        )}
        <Group grow align="flex-start">
          <Select label={t('e_match')} description={t('e_match_hint')} value={f.match ?? ''} allowDeselect={false}
            data={[{ value: '', label: t('e_match_none') }, { value: 'bittorrent', label: 'BitTorrent' }]}
            onChange={(v) => setF({ ...f, match: v || undefined })} />
          <TagsInput label={t('e_ports')} description={t('e_ports_hint')} disabled={!!f.match} value={(f.ports ?? []).map(String)}
            onChange={(v) => { const ps = v.map(Number).filter((n) => Number.isInteger(n) && n > 0 && n < 65536); setF({ ...f, ports: ps.length ? ps : undefined }); }} />
        </Group>
        <Textarea label={t('e_urls')} description={t('e_urls_hint')} autosize minRows={2} value={text.urls} onChange={(e) => setText({ ...text, urls: e.currentTarget.value })} />
        <Textarea label={t('e_asns')} description={t('e_asns_hint')} autosize minRows={2} placeholder="AS12345" value={text.asns} onChange={(e) => setText({ ...text, asns: e.currentTarget.value })} />
        <Textarea label={t('e_cidrs')} description={t('e_cidrs_hint')} autosize minRows={3} placeholder="203.0.113.0/24" value={text.cidrs} onChange={(e) => setText({ ...text, cidrs: e.currentTarget.value })} />
        <Textarea label={t('e_except')} description={t('e_except_hint')} autosize minRows={1} value={text.except} onChange={(e) => setText({ ...text, except: e.currentTarget.value })} />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>{c('cancel')}</Button>
          <Button loading={saving} disabled={idBad} onClick={async () => {
            setSaving(true);
            await onSave({ ...f, name: f.name || f.id, urls: lines(text.urls), asns: lines(text.asns), cidrs: lines(text.cidrs), except: lines(text.except) });
            setSaving(false);
          }}>{c('save')}</Button>
        </Group>
      </Stack>
    </Drawer>
  );
}
