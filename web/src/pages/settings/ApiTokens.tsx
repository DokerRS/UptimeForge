import {
  ActionIcon, Alert, Anchor, Badge, Button, Card, Group, Modal, NumberInput, Select, Skeleton, Stack, Switch, Table, Text, TextInput, Tooltip,
} from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconKey, IconPlus, IconTrash } from '@tabler/icons-react';
import dayjs from 'dayjs';
import { useState, type FormEvent } from 'react';
import { enc, useApiMutation, useApiTokens, type ApiToken, type ApiTokenCreated } from '../../api';
import { CopyBlock, notifyError, notifyOk, PageHeader } from '../../components/Misc';
import { ago } from '../../format';
import { useCommon, useLang, useT } from '../../i18n';

const DOCS = 'https://github.com/wh3r3ar3you/UptimeForge/blob/main/docs/api.md';

const L = {
  ru: {
    title: 'API', subtitle: 'Токены публичного API проверок: запуск проверок с точек проверки по запросу', docs: 'Документация API',
    create: 'Создать токен', name: 'Название', points: 'Точки', points_checkers: 'Агенты проверок', points_hub: 'Агенты и хаб',
    concurrent: 'Одновременно', per_hour: 'В час', limits: 'Лимиты (одновременно / в час)', secrets: 'Секреты', yes: 'да', no: 'нет',
    created: 'Создан', last_used: 'Использован', revoke: 'Отозвать', revoke_title: 'Отозвать токен',
    revoke_confirm: 'Отозвать токен «{0}»? Клиенты с ним сразу перестанут работать. Это действие не отменить.', revoked: 'Токен отозван',
    empty: 'Токенов пока нет', concurrent_hint: 'Сколько проверок токен может вести одновременно (1–20)',
    per_hour_hint: 'Сколько проверок токен может начать за час (1–10000)',
    secrets_hint: 'Разрешить проверки с секретами: ссылки VPN, секреты MTProxy, логины и пароли',
    points_hint: 'Хаб считается точкой, только если выбран второй вариант', made: 'Токен создан', made_for: 'Токен «{0}»',
    once: 'Больше не покажем', once_hint: 'Скопируйте токен сейчас: хранится только его хеш, восстановить токен нельзя.', done: 'Готово',
    name_required: 'Укажите название',
  },
  en: {
    title: 'API', subtitle: 'Tokens for the public Checks API: run checks from the check points on request', docs: 'API documentation',
    create: 'Create token', name: 'Name', points: 'Points', points_checkers: 'Checker agents', points_hub: 'Checker agents and the hub',
    concurrent: 'Concurrent', per_hour: 'Per hour', limits: 'Limits (concurrent / per hour)', secrets: 'Secrets', yes: 'yes', no: 'no',
    created: 'Created', last_used: 'Last used', revoke: 'Revoke', revoke_title: 'Revoke token',
    revoke_confirm: 'Revoke token “{0}”? Clients using it stop working at once. This cannot be undone.', revoked: 'Token revoked',
    empty: 'No tokens yet', concurrent_hint: 'How many runs the token may have going at once (1–20)',
    per_hour_hint: 'How many runs the token may start per hour (1–10000)',
    secrets_hint: 'Allow checks that carry secrets: VPN links, MTProxy secrets, logins and passwords',
    points_hint: 'The hub is a check point only with the second option', made: 'Token created', made_for: 'Token “{0}”',
    once: 'Shown only once', once_hint: 'Copy the token now: only its hash is kept and it cannot be shown again.', done: 'Done',
    name_required: 'Enter a name',
  },
};

const badgeStyles = { root: { textTransform: 'none' as const, flex: 'none' }, label: { overflow: 'visible' } };

function CreateToken({ opened, onClose, onMade }: { opened: boolean; onClose: () => void; onMade: (m: ApiTokenCreated) => void }) {
  const t = useT(L);
  const c = useCommon();
  const [name, setName] = useState('');
  const [points, setPoints] = useState<string>('checkers');
  const [concurrent, setConcurrent] = useState<number | string>(3);
  const [perHour, setPerHour] = useState<number | string>(60);
  const [secrets, setSecrets] = useState(true);
  const [tried, setTried] = useState(false);
  const create = useApiMutation<Record<string, unknown>, ApiTokenCreated>('POST', () => '/api/v1/api-tokens', (b) => b);
  const close = () => {
    setName(''); setPoints('checkers'); setConcurrent(3); setPerHour(60); setSecrets(true); setTried(false);
    onClose();
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (!name.trim()) return;
    create.mutate(
      { name: name.trim(), points, concurrent: Number(concurrent) || 3, per_hour: Number(perHour) || 60, secrets },
      { onSuccess: (m) => { onMade(m); create.reset(); close(); }, onError: notifyError },
    );
  };
  return (
    <Modal opened={opened} onClose={close} title={<Text fw={650}>{t('create')}</Text>}>
      <form onSubmit={submit}>
        <Stack>
          <TextInput label={t('name')} value={name} onChange={(e) => setName(e.currentTarget.value)} maxLength={64}
            error={tried && !name.trim() ? t('name_required') : undefined} required data-autofocus autoComplete="off" />
          <Select label={t('points')} description={t('points_hint')} value={points} onChange={(v) => setPoints(v ?? 'checkers')} allowDeselect={false}
            data={[{ value: 'checkers', label: t('points_checkers') }, { value: 'checkers+hub', label: t('points_hub') }]} />
          <NumberInput label={t('concurrent')} description={t('concurrent_hint')} value={concurrent} onChange={setConcurrent} min={1} max={20} allowDecimal={false} />
          <NumberInput label={t('per_hour')} description={t('per_hour_hint')} value={perHour} onChange={setPerHour} min={1} max={10000} allowDecimal={false} />
          <Switch label={t('secrets')} description={t('secrets_hint')} checked={secrets} onChange={(e) => setSecrets(e.currentTarget.checked)} />
          <Group justify="flex-end" mt="xs">
            <Button variant="default" onClick={close}>{c('cancel')}</Button>
            <Button type="submit" loading={create.isPending} leftSection={<IconKey size={16} />}>{t('create')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

export default function ApiTokens() {
  const t = useT(L);
  const c = useCommon();
  const { lang } = useLang();
  const q = useApiTokens();
  const [creating, setCreating] = useState(false);
  const [made, setMade] = useState<ApiTokenCreated | null>(null);
  const revoke = useApiMutation<string>('DELETE', (id) => `/api/v1/api-tokens/${enc(id)}`);

  const confirmRevoke = (tok: ApiToken) =>
    modals.openConfirmModal({
      title: <Text fw={650}>{t('revoke_title')}</Text>,
      children: <Text size="sm">{t('revoke_confirm', tok.name)}</Text>,
      labels: { confirm: t('revoke'), cancel: c('cancel') },
      confirmProps: { color: 'red' },
      onConfirm: () => revoke.mutate(tok.id, { onSuccess: () => notifyOk(t('revoked')), onError: notifyError }),
    });

  const items = q.data?.items ?? [];

  return (
    <>
      <PageHeader
        title={t('title')}
        subtitle={t('subtitle')}
        right={<Button leftSection={<IconPlus size={16} />} onClick={() => setCreating(true)}>{t('create')}</Button>}
      />
      <Stack gap="lg">
        {q.isError && <Alert color="red">{q.error.message}</Alert>}
        <Text size="sm"><Anchor href={DOCS} target="_blank" rel="noreferrer noopener">{t('docs')}</Anchor></Text>
        <Card padding={0}>
          <Table.ScrollContainer minWidth={760}>
            <Table className="uf-table" verticalSpacing="sm" horizontalSpacing="md" style={{ whiteSpace: 'nowrap' }}>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('name')}</Table.Th>
                  <Table.Th>{t('points')}</Table.Th>
                  <Table.Th>{t('limits')}</Table.Th>
                  <Table.Th>{t('secrets')}</Table.Th>
                  <Table.Th>{t('created')}</Table.Th>
                  <Table.Th>{t('last_used')}</Table.Th>
                  <Table.Th w={60} />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {q.isLoading && [0, 1].map((i) => <Table.Tr key={i}><Table.Td colSpan={7}><Skeleton h={28} /></Table.Td></Table.Tr>)}
                {!q.isLoading && items.length === 0 && (
                  <Table.Tr><Table.Td colSpan={7}><Text size="sm" c="dimmed" ta="center" py="md">{t('empty')}</Text></Table.Td></Table.Tr>
                )}
                {items.map((k) => (
                  <Table.Tr key={k.id}>
                    <Table.Td><Text size="sm" fw={600}>{k.name}</Text></Table.Td>
                    <Table.Td><Text size="sm">{k.points === 'checkers+hub' ? t('points_hub') : t('points_checkers')}</Text></Table.Td>
                    <Table.Td><Text size="sm">{k.concurrent} / {k.per_hour}</Text></Table.Td>
                    <Table.Td>
                      <Badge variant="light" color={k.secrets ? 'forge' : 'gray'} styles={badgeStyles}>{k.secrets ? t('yes') : t('no')}</Badge>
                    </Table.Td>
                    <Table.Td>
                      <Tooltip label={dayjs(k.created).format('DD.MM.YYYY HH:mm')}>
                        <Text size="sm" c="dimmed" span>{ago(k.created, lang)}</Text>
                      </Tooltip>
                    </Table.Td>
                    <Table.Td>
                      {k.last_used && dayjs(k.last_used).year() > 2000 ? (
                        <Tooltip label={dayjs(k.last_used).format('DD.MM.YYYY HH:mm')}>
                          <Text size="sm" c="dimmed" span>{ago(k.last_used, lang)}</Text>
                        </Tooltip>
                      ) : <Text size="sm" c="dimmed" span>{c('never')}</Text>}
                    </Table.Td>
                    <Table.Td>
                      <Group justify="flex-end" wrap="nowrap">
                        <Tooltip label={t('revoke')}>
                          <ActionIcon variant="subtle" color="red" size="lg" onClick={() => confirmRevoke(k)} aria-label={t('revoke')}>
                            <IconTrash size={17} />
                          </ActionIcon>
                        </Tooltip>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Card>
      </Stack>
      <CreateToken opened={creating} onClose={() => setCreating(false)} onMade={setMade} />
      <Modal opened={!!made} onClose={() => setMade(null)} title={<Text fw={650}>{t('made')}</Text>} size="lg"
        closeOnClickOutside={false} closeOnEscape={false} withCloseButton={false}>
        {made && (
          <Stack>
            <Text size="sm" c="dimmed">{t('made_for', made.item.name)}</Text>
            <CopyBlock value={made.token} />
            <Alert color="yellow" title={t('once')}>{t('once_hint')}</Alert>
            <Group justify="flex-end">
              <Button onClick={() => setMade(null)}>{t('done')}</Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </>
  );
}
