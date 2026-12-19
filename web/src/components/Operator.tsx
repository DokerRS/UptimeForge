import { Badge, Group, Text, Tooltip } from '@mantine/core';
import { IconAntennaBars5, IconAntennaBarsOff } from '@tabler/icons-react';
import type { ExitView } from '../api';
import { flag } from '../format';
import { useLang } from '../i18n';

/** OPERATORS are the mobile operators the hub tells apart (internal/mobile), with brand-like colours. */
export const OPERATORS: { id: string; ru: string; en: string; bg: string; fg: string; mark: string }[] = [
  { id: 'mts', ru: 'МТС', en: 'MTS', bg: '#e30611', fg: '#fff', mark: 'М' },
  { id: 'beeline', ru: 'Билайн', en: 'Beeline', bg: '#ffd200', fg: '#000', mark: 'Б' },
  { id: 'megafon', ru: 'МегаФон', en: 'MegaFon', bg: '#00b956', fg: '#fff', mark: 'Мф' },
  { id: 't2', ru: 'Т2', en: 'T2', bg: '#1f2229', fg: '#fff', mark: 'T2' },
  { id: 'yota', ru: 'Yota', en: 'Yota', bg: '#00aeef', fg: '#fff', mark: 'Y' },
  { id: 'rostelecom', ru: 'Ростелеком', en: 'Rostelecom', bg: '#7700ff', fg: '#fff', mark: 'Р' },
  { id: 'motiv', ru: 'Мотив', en: 'Motiv', bg: '#e4007c', fg: '#fff', mark: 'Мт' },
  { id: 'win', ru: 'Win mobile', en: 'Win mobile', bg: '#ff6a00', fg: '#fff', mark: 'W' },
  { id: 'kcell', ru: 'Kcell', en: 'Kcell', bg: '#7b2d8e', fg: '#fff', mark: 'K' },
  { id: 'beeline-kz', ru: 'Билайн KZ', en: 'Beeline KZ', bg: '#ffd200', fg: '#000', mark: 'Бkz' },
  { id: 'tele2-kz', ru: 'Tele2/Altel KZ', en: 'Tele2/Altel KZ', bg: '#1f2229', fg: '#fff', mark: 'T2kz' },
  { id: 'a1-by', ru: 'A1 BY', en: 'A1 BY', bg: '#da291c', fg: '#fff', mark: 'A1' },
  { id: 'mts-by', ru: 'МТС BY', en: 'MTS BY', bg: '#e30611', fg: '#fff', mark: 'Мby' },
  { id: 'life-by', ru: 'life:) BY', en: 'life:) BY', bg: '#ffcc00', fg: '#000', mark: 'L' },
  { id: 'other', ru: 'Не мобильная сеть', en: 'Not a mobile network', bg: '#868e96', fg: '#fff', mark: '?' },
];

export function operatorOf(id?: string) {
  return OPERATORS.find((o) => o.id === id);
}

export function operatorName(id: string | undefined, lang: 'ru' | 'en') {
  const o = operatorOf(id);
  return o ? o[lang] : id ?? '';
}

/** OperatorIcon is a round mark in the operator's colour. */
export function OperatorIcon({ id, size = 18 }: { id?: string; size?: number }) {
  const o = operatorOf(id);
  if (!o) return null;
  return (
    <span aria-hidden style={{
      display: 'inline-flex', alignItems: 'center', justifyContent: 'center', width: size, height: size, borderRadius: '50%',
      background: o.bg, color: o.fg, fontSize: Math.max(8, size * (o.mark.length > 2 ? 0.36 : o.mark.length > 1 ? 0.45 : 0.58)), fontWeight: 800,
      lineHeight: 1, flex: 'none', boxShadow: o.bg === '#ffd200' || o.bg === '#ffcc00' ? 'inset 0 0 0 1px rgba(0,0,0,.25)' : undefined,
    }}>{o.mark}</span>
  );
}

const L = {
  ru: { exit: 'Выход', since: 'адрес с {0}', changes: 'смен адреса: {0}', expected: 'куплен как {0}', wrong: 'не тот оператор', unknown: 'оператор не определён', failed: 'последняя проверка выхода не удалась', checked: 'проверено {0}' },
  en: { exit: 'Exit', since: 'address since {0}', changes: 'address changes: {0}', expected: 'bought as {0}', wrong: 'wrong operator', unknown: 'operator unknown', failed: 'the last exit lookup failed', checked: 'checked {0}' },
};

/** ExitBadge shows a mobile probe's exit operator, with the address and network in its tooltip. */
export function ExitBadge({ exit, size = 'sm' }: { exit?: ExitView; size?: 'xs' | 'sm' | 'md' }) {
  const { lang } = useLang();
  const t = (k: keyof typeof L.ru, ...a: string[]) => a.reduce((s, v, i) => s.replace(`{${i}}`, v), L[lang][k]);
  if (!exit) return null;
  const when = (s?: string) => (s ? new Date(s).toLocaleString(lang === 'ru' ? 'ru-RU' : 'en-GB', { dateStyle: 'short', timeStyle: 'short' }) : '');
  const color = exit.mismatch ? 'red' : exit.error ? 'yellow' : 'gray';
  return (
    <Tooltip multiline w={300} label={
      <Stack0>
        <Text size="xs" fw={600}>{t('exit')}: {exit.ip ?? '…'} {exit.country ? flag(exit.country) : ''}</Text>
        {exit.org && <Text size="xs">{exit.asn ? `${exit.asn.toUpperCase()} · ` : ''}{exit.org}</Text>}
        {exit.expected && <Text size="xs">{t('expected', operatorName(exit.expected, lang))}</Text>}
        {exit.since && <Text size="xs">{t('since', when(exit.since))}</Text>}
        {!!exit.changes && <Text size="xs">{t('changes', String(exit.changes))}</Text>}
        {exit.error && <Text size="xs" c="yellow.3">{t('failed')}: {exit.error}</Text>}
        <Text size="xs" c="dimmed">{t('checked', when(exit.at))}</Text>
      </Stack0>
    }>
      <Badge size={size} variant="light" color={color} radius="sm" styles={{ root: { textTransform: 'none', overflow: 'visible' }, label: { overflow: 'visible' } }}
        leftSection={exit.operator ? <OperatorIcon id={exit.operator} size={size === 'xs' ? 12 : 15} /> : exit.error ? <IconAntennaBarsOff size={12} /> : <IconAntennaBars5 size={12} />}>
        {exit.operator ? operatorName(exit.operator, lang) : t('unknown')}{exit.mismatch ? ` · ${t('wrong')}` : ''}
      </Badge>
    </Tooltip>
  );
}

function Stack0({ children }: { children: React.ReactNode }) {
  return <Group gap={2} style={{ flexDirection: 'column', alignItems: 'flex-start' }}>{children}</Group>;
}
