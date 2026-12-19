import { QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';

// ---- Types mirroring the hub's JSON ----

export type Kind = 'ok' | 'unknown' | 'partial' | 'blocked' | 'down' | 'probe_offline' | 'probe_no_net' | 'exit_mismatch' | 'host' | 'users_drop' | 'node_down' | 'agent_update' | 'paused';
export type Severity = 'critical' | 'warning' | 'info';

export interface ProbeLine {
  probe: string; name: string; region?: string; ok: boolean; reason?: string; error?: string; latency_ms?: number; bytes?: number;
}

export interface Incident {
  id: string; key: string; name: string; group?: string; type?: string; target?: string;
  kind: Kind; worst: Kind; region?: string; severity: Severity; lines?: ProbeLine[]; note?: string;
  peak_failing?: number; peak_total?: number;
  started: string; updated: string; resolved?: string;
  ack_by?: string; muted_until?: string; muted_by?: string; notified?: boolean;
  /** The incident that explains this one (it was not announced), and what an incident took down with it. */
  cause?: string; affected?: string[];
  /** Host threshold incidents: the metric, its latest and worst value, and the rule. */
  host?: { metric: HostMetric; value: number; peak: number; above: number; for_s?: number };
  /** Users online collapse on a Remnawave node: the usual level, now, the lowest seen. */
  drop?: { before: number; now: number; low: number; connected: boolean };
}

export type HostMetric = 'cpu' | 'mem' | 'disk' | 'swap' | 'steal' | 'iowait' | 'load';
export interface HostRule { metric: HostMetric; above: number; for?: string; off?: boolean }

export interface ProbeCell {
  probe: string; failing: boolean; status?: 'up' | 'down'; latency?: number; ttfb?: number; bps?: number;
  reason?: string; error?: string; at?: string; uptime_24h?: number; dc_ms?: string; dc_down?: string;
}

export interface CheckRow {
  id: string; name: string; group?: string; tags?: string[]; parents?: string[]; parents_auto?: boolean; type: string; target?: string; parent?: string; interval?: string;
  verdict: Kind; region?: string; paused?: boolean; managed?: boolean; subscription?: boolean; children?: number;
  probes: ProbeCell[]; uptime_24h?: number; latency_24h?: number; incident?: Incident;
}

export interface SysInfo {
  hostname: string; os: string; platform?: string; kernel?: string; arch: string; cpu_model?: string; cores?: number;
  mem_total?: number; boot_time?: number; nics?: string[]; link_mbps?: number; virtualization?: string;
}

export interface Metrics {
  cpu: number; mem_used: number; mem_total: number; swap_used?: number; disk_used: number; disk_total: number;
  rx: number; tx: number; load1: number; load5: number; load15: number; uptime: number; tcp?: number; ext?: HostExt;
}

/** Detail sent by agents from this version on; absent from older ones. */
export interface HostExt {
  cpu_user: number; cpu_system: number; cpu_iowait: number; cpu_steal: number; cpu_irq: number; mem_cache: number; swap_total: number;
  disk_read: number; disk_write: number; disk_rops: number; disk_wops: number; disk_util: number;
  rx_pkts: number; tx_pkts: number; net_err: number; procs: number; procs_blocked: number;
}

export interface ProbeStatus {
  id: string; name: string; labels: Record<string, string>; region?: string; mode: 'agent' | 'via' | 'local';
  online: boolean; internet: boolean; since: string; version?: string; host?: string;
  sysinfo?: SysInfo; metrics?: Metrics; metrics_at?: string; checks: number; failing: number;
  /** Where an agent connects from; the address only for admins. */
  network?: NetworkView;
  /** Where a mobile proxy probe's traffic leaves; the address only for admins. */
  exit?: ExitView;
  /** A strict mobile probe left on another operator: its rows are out of verdicts. */
  wrong_exit?: boolean;
  firewall?: FirewallState;
}

export interface ExitView {
  ip?: string; country?: string; asn?: string; org?: string;
  /** Mobile operator id (OPERATORS), 'other', or empty when unknown. */
  operator?: string; expected?: string; mismatch?: boolean;
  /** The last lookup failed; the rest is the one before. */
  error?: string; at: string; since?: string; changes?: number;
}

export interface MobileConfig {
  operator?: string; every?: string; light?: boolean; min_interval?: string; strict?: boolean;
}

export interface NetworkView {
  ip?: string; country?: string; asn?: string; org?: string; isp?: string; at: string;
  /** The address is what the agent reported (the hub saw a private one, or a domestic service's answer). */
  reported?: boolean;
  /** Where a checker's foreign traffic leaves from when its router sends it through a VPN. */
  via?: NetworkView;
  /** The home network the agent reported, unverified: shown, never used for labels. */
  hint?: NetworkView;
}

export interface Spec {
  id: string; type: string; interval?: string; timeout?: string;
  http?: { url?: string; method?: string; headers?: Record<string, string>; expect_status?: number[]; keyword?: string; insecure?: boolean };
  tcp?: { address: string };
  tls?: { address: string; server_name?: string; min_days?: number };
  dns?: { name: string; server?: string; expect?: string };
  xray?: {
    link?: string; outbound?: Record<string, unknown>; subscription?: string; user_agent?: string; filter?: string;
    url?: string; download_url?: string; download_bytes?: number; heavy_every?: number; stall_timeout?: string;
    egress?: boolean; expect_egress?: string[];
    hwid?: string; headers?: Record<string, string>; exclude?: string; protocols?: string[]; balancers?: 'all' | 'first';
    keep_stubs?: boolean; group_by?: string; name_template?: string; max_configs?: number;
  };
  mtproto?: { link?: string; address?: string; secret?: string; dc?: number };
  params?: Record<string, string>; keyword?: string; keyword_invert?: boolean;
}

export interface CheckConfig extends Spec {
  name?: string; group?: string; tags?: string[]; depends_on?: string[]; probes?: string[]; exclude?: string[]; retries?: number; min_failing?: number;
  severity?: '' | 'critical' | 'warning'; refresh?: string; paused?: boolean;
}

export interface CatalogField {
  name: string; kind: 'text' | 'password' | 'number' | 'bool' | 'select' | 'textarea'; required?: boolean; secret?: boolean;
  default?: string; options?: string[]; advanced?: boolean; show_if?: string;
  /** Holds URLs, one per line: a credential in one makes the check carry secrets. */
  url?: boolean;
}
export interface CatalogEntry {
  type: string; preset?: string; category: string; fields?: CatalogField[]; keyword?: boolean; hub_only?: boolean; needs?: string;
}

export interface TelegramRoute { off?: boolean; chat_id?: number; topic?: number; silent?: boolean }
export interface TelegramRule { tags?: string[]; groups?: string[]; events?: string[]; min_severity?: 'critical' | 'warning'; route: TelegramRoute }

export interface ProbeConfig {
  id: string; name: string; labels?: Record<string, string>; concurrency?: number; baseline?: Spec[];
  via?: string; local?: boolean; probing?: boolean;
  /** '' or 'server': our infrastructure; 'checker': a volunteer probe point. Agents only. */
  role?: '' | 'server' | 'checker';
  /** A checker that may run checks carrying secrets (VPN links, passwords). */
  trusted?: boolean;
  /** Labels set by hand: the network lookup leaves them alone. */
  labels_locked?: string[];
  /** The Remnawave panel node (its uuid) this server is, when their names differ. */
  remnawave_node?: string;
  /** Set by hand in the servers list; empty: a node when the panel has it, else infra. */
  class?: ServerClass;
  /** A proxy probe that is a mobile or residential exit. */
  mobile?: MobileConfig;
  firewall?: ProbeFirewall;
}

export type ServerClass = 'node' | 'infra';

/** isChecker: a volunteer probe point, not our infrastructure. */
export const isChecker = (p: { config?: ProbeConfig; labels?: Record<string, string> }) =>
  p.config?.role === 'checker' || p.labels?.role === 'checker';

export interface ProbeRow extends ProbeStatus {
  config: ProbeConfig; managed: boolean;
  /** Bytes moved over the last day, from stored metrics. */
  traffic_24h?: { rx: number; tx: number };
  /** The uuid of the Remnawave node this server is: linked by hand, by name or by address (the hub matches). */
  rw_node?: string;
  /** The class in effect; none for a checker. */
  class?: ServerClass;
}

/** An invite code for a checker agent; the code itself is shown once, on creation. */
export interface Invite { id: string; name?: string; trusted: boolean; created: string; expires: string; used: boolean }
export interface InviteCreated { invite: Invite; code: string; command: string; expires: string; warning?: string }

export interface Install { token: string; compose: string; compose_cmd: string; script: string; docker: string; binary: string; warning?: string }

export interface Point { t: number; n: number; up: number; lat?: number; lat_min?: number; lat_max?: number; ttfb?: number; bps?: number }

export interface SysPoint {
  t: number; cpu: number; cpu_max: number; mem: number; mem_total: number; disk: number; disk_total: number;
  rx: number; rx_max: number; tx: number; tx_max: number; load1: number; load5: number; load15: number;
  /** Detail columns and their "<name>_max" peaks; missing where old agents sent none. */
  x?: Record<string, number>;
}

export interface Spark { t: number[]; cpu: number[]; rx: number[]; tx: number[] }

export interface UptimeDay { day: string; up: number | null; worst?: Kind; down_s: number; degraded_s: number; incidents: number }

export interface BaseStat { current: string; previous: string; difference: string }

export interface RemnawaveNode {
  uuid: string; name: string; address: string; port: number | null; isConnected: boolean; isDisabled: boolean; isConnecting: boolean;
  lastStatusChange: string | null; lastStatusMessage: string | null; trafficLimitBytes: number | null; trafficUsedBytes: number | null;
  countryCode: string; usersOnline: number; xrayUptime: number; versions: { xray: string; node: string } | null;
  system: {
    info: { cpus: number; cpuModel: string; memoryTotal: number; hostname: string };
    stats: { memoryFree: number; memoryUsed: number; uptime: number; loadAvg: number[];
      interface: { interface: string; rxBytesPerSec: number; txBytesPerSec: number } | null };
  } | null;
  provider: { name: string } | null; tags: string[];
}

export interface RemnawaveView {
  configured: boolean; fetched?: string; error?: string;
  stats?: {
    system: {
      cpu: { cores: number }; memory: { total: number; free: number; used: number }; uptime: number;
      users: { statusCounts: Record<string, number>; totalUsers: number };
      onlineStats: { lastDay: number; lastWeek: number; neverOnline: number; onlineNow: number };
      nodes: { totalOnline: number; totalBytesLifetime: string };
    };
    bandwidth: {
      bandwidthLastTwoDays: BaseStat; bandwidthLastSevenDays: BaseStat; bandwidthLast30Days: BaseStat;
      bandwidthCalendarMonth: BaseStat; bandwidthCurrentYear: BaseStat;
    };
    runtime: { rss: number; heapUsed: number; eventLoopDelayMs: number; instanceType: string; instanceId: string }[] | null;
    nodesTotal: number; nodesOnline: number; nodesDisabled: number;
  };
  nodes?: RemnawaveNode[];
  usage?: { categories: string[]; topNodes: { uuid: string; name: string; countryCode: string; total: number }[] };
}

export interface Overview {
  time: string; counts: Record<string, number>; checks: CheckRow[]; probes: ProbeStatus[];
  incidents: Incident[]; recent: Incident[]; traffic: { rx: number; tx: number }; remnawave: RemnawaveView;
}

export interface HubConfig {
  public_url?: string; timezone?: string; lang?: string; region_label?: string; offline_grace?: string;
  /** Which agents the hub updates to its own version; empty means all. */
  agent_update?: AgentUpdateMode | '';
  heartbeat: { url?: string; interval?: string };
  defaults: { interval?: string; timeout?: string; retries?: number };
  baseline: Spec[] | null;
  alerts: { quiet_hours?: string; remind_every?: string; host?: HostRule[]; report?: { off?: boolean; day?: string; at?: string } };
  templates?: Record<string, Record<string, string>>;
  telegram?: { token: string; chat_id: number; topics?: Record<string, number>; routes?: Record<string, TelegramRoute>; rules?: TelegramRule[]; api_url?: string; proxy?: string; admins?: number[] } | null;
  webhook?: { url: string; headers?: Record<string, string>; secret?: string } | null;
  status_relay?: StatusRelayConfig | null;
  remnawave?: { url: string; token: string; headers?: Record<string, string> ; drop?: { off?: boolean; percent?: number; min_users?: number; window?: string }; prune?: boolean; abuse?: AbuseRule; trials?: TrialsRule; bridges?: BridgeMapConfig } | null;
}

/** remnawave.bridges: the bridge map page (off unless enabled). metrics_url's login comes back masked. */
export interface BridgeMapConfig { enabled: boolean; nodes?: string[]; aliases?: Record<string, string>; metrics_url?: string }
export interface BridgeNode { uuid: string; name: string; country: string; address: string; online: boolean; disabled?: boolean; users: number; bridge: boolean }
export interface BridgeExternal { id: string; host: string; country?: string }
export interface BridgeTag {
  tag: string; protocol: string; address: string; port?: number; network?: string; security?: string; balancers?: string[];
  /** bits per second; null while unknown. */
  up_bps: number | null; down_bps: number | null;
  /** The rate is unknown because the panel's rounded counter is too coarse for it. */
  coarse?: boolean;
}
export interface BridgeLink {
  id: string; from: string; to: string; to_kind: 'node' | 'external'; tags: BridgeTag[];
  up_bps: number | null; down_bps: number | null; active: boolean;
  /** Some tags have no rate: the numbers are a lower bound. */
  partial?: boolean;
  /** [unix seconds, bits per second], one a minute over the last hour; only on active links. */
  history?: [number, number][];
}
export interface BridgeView {
  enabled: boolean; configured: boolean; fetched?: string; error?: string; source?: 'api' | 'metrics';
  mode?: 'auto' | 'marked'; nodes?: BridgeNode[]; externals?: BridgeExternal[]; links?: BridgeLink[]; candidates?: string[];
}

/** status_relay: where the hub pushes its status pages (secret masked by the hub). */
export interface StatusRelayConfig { url: string; secret: string; pages?: string[]; interval?: string }
export interface StatusRelayPage {
  slug: string; state?: string; removing?: boolean; last_ok?: string; last_try?: string; last_status?: number; last_error?: string;
}
export interface StatusRelayState {
  configured: boolean; url?: string; pages: string[]; interval?: string; last_round?: string; error?: string;
  /** error_code: known_unreadable, no_builder, pages_unreadable (a newer hub may add more: fall back to error). */
  error_code?: string; results: StatusRelayPage[] | null;
}

export interface Settings { config: HubConfig; managed: Record<string, boolean> }

export type AgentUpdateMode = 'all' | 'checkers' | 'off';
/** The agent-update rollout (internal/hub/rollout.go RolloutStatus + internal/api RolloutView). */
export interface Rollout {
  version: string; mode: AgentUpdateMode;
  /** 1 one agent, 2 10%, 3 everyone; 0 before the first. */
  stage: number;
  updated: number; pending: number; in_flight: string[];
  failed: { probe: string; error: string }[];
  halted: boolean; done: boolean;
  /** Agents not under the launcher: updated by hand or reinstalled. */
  need_reinstall: string[];
  /** Why nothing is sent at all ("no signed agents on this hub"); absent when the rollout can run. */
  blocked?: string;
  /** Agents under the launcher whose platform the hub serves no binary for. */
  unsupported: string[];
  /** Display names by probe ID; a probe without one is missing. */
  names: Record<string, string>;
  /** False for a development build of the hub: it updates no agents. */
  release: boolean;
}

export interface User { id: number; username: string; role: 'admin' | 'viewer'; created: string }

export interface Meta {
  version: string; time: string; timezone: string; lang: string; region_label: string; public_url: string;
  check_types: string[]; check_catalog: CatalogEntry[]; user: User;
  /** The built-in server thresholds; settings override them metric by metric. */
  host_rules: HostRule[];
  /** Whether the bridge map page is turned on. */
  bridges?: boolean;
}

export interface RunOutcome { probe: string; name: string; region?: string; result?: Result; error?: string }
export interface Result {
  check: string; status: 'up' | 'down'; reason?: string; error?: string; latency_ms: number;
  phases?: Record<string, number>; bytes?: number; bps?: number; heavy?: boolean; info?: Record<string, string>;
}
export interface RunRow { name: string; target: string; type: string; outcomes: RunOutcome[]; error?: string }

export interface Location { node: string; name?: string; country?: string; hidden?: boolean }
export interface Locations { mode?: 'country' | 'node' | 'country_expand'; items?: Location[]; uptime?: boolean }
export interface StatusPage {
  slug: string; title: string; description?: string; groups: { name: string; checks: string[] }[];
  kind?: 'groups' | 'locations'; locations?: Locations;
}

// ---- Transport ----

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    /* not JSON */
  }
  if (!res.ok) {
    const msg = (data as { error?: string } | null)?.error ?? `HTTP ${res.status}`;
    if (res.status === 401 && !path.startsWith('/api/v1/auth/')) {
      queryClient.invalidateQueries({ queryKey: ['auth'] });
    }
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

/**
 * apiStream sends a request whose answer is NDJSON and calls onLine with each
 * line as it arrives. An error status is thrown as by api(); aborting the
 * signal stops reading.
 */
export async function apiStream(path: string, body: unknown, onLine: (line: unknown) => void, signal?: AbortSignal): Promise<void> {
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });
  if (!res.ok || !res.body) {
    let msg = `HTTP ${res.status}`;
    try {
      msg = ((await res.json()) as { error?: string }).error ?? msg;
    } catch {
      /* not JSON */
    }
    if (res.status === 401) queryClient.invalidateQueries({ queryKey: ['auth'] });
    throw new ApiError(res.status, msg);
  }
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += value;
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (line) onLine(JSON.parse(line));
    }
  }
  if (buf.trim()) onLine(JSON.parse(buf));
}

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2, refetchOnWindowFocus: true, staleTime: 3000 },
  },
});

export const enc = encodeURIComponent;
/** How often a page that shows live state polls. */
const LIVE = 15_000;

/**
 * Live is how a query keeps up: polled on the page that shows it, or taken
 * from the cache (whoever else polls it keeps it fresh) where it only names
 * things, such as dependency labels.
 */
export type Live = { live?: boolean };
const cadence = (o: Live | undefined, every: number) =>
  o?.live === false ? { refetchInterval: false as const, staleTime: 60_000 } : { refetchInterval: every };

// ---- Queries ----

export const useAuth = () =>
  useQuery({ queryKey: ['auth'], queryFn: () => api<{ setup_required: boolean; user?: User }>('GET', '/api/v1/auth/state') });
export const useMeta = () => useQuery({ queryKey: ['meta'], queryFn: () => api<Meta>('GET', '/api/v1/meta') });
/** useIsAdmin: viewers see the same pages without the buttons that change things. */
export const useIsAdmin = () => useMeta().data?.user.role === 'admin';
const overviewQuery = { queryKey: ['overview'], queryFn: () => api<Overview>('GET', '/api/v1/overview') };
export const useOverview = () => useQuery({ ...overviewQuery, refetchInterval: LIVE });
/**
 * useOverviewCounts feeds the navigation badge on every page. It polls slowly
 * and shares the overview query: on the dashboard, whose own observer polls
 * faster, it costs nothing extra; select keeps the layout from re-rendering
 * when only the rest of the overview changed.
 */
export const useOverviewCounts = () =>
  useQuery({ ...overviewQuery, refetchInterval: 30_000, select: (d: Overview) => d.counts });
/** Bar is one bucket of a check's pulse (see /api/v1/checks/bars). */
export interface Bar { n: number; up: number; worst?: string }

export const useCheckBars = () =>
  useQuery({
    queryKey: ['check-bars'],
    queryFn: () => api<{ from: number; to: number; step_s: number; bars: Record<string, Bar[]> }>('GET', '/api/v1/checks/bars?window=24h&buckets=48'),
    refetchInterval: 60_000,
  });

export const useChecks = (o?: Live) =>
  useQuery({
    queryKey: ['checks'],
    queryFn: () => api<{ checks: CheckRow[]; probes: ProbeStatus[] }>('GET', '/api/v1/checks'),
    ...cadence(o, LIVE),
  });
export const useCheck = (id: string) =>
  useQuery({
    queryKey: ['check', id],
    queryFn: () =>
      api<{ check: CheckRow | null; config: CheckConfig; managed: boolean; children: CheckRow[]; incidents: Incident[]; probes: ProbeStatus[] }>(
        'GET', `/api/v1/checks/${enc(id)}`),
    refetchInterval: LIVE,
  });
export const useCheckSeries = (id: string, q: string) =>
  useQuery({
    queryKey: ['series', id, q],
    queryFn: () => api<{ from: number; to: number; probes: Record<string, Point[]> }>('GET', `/api/v1/checks/${enc(id)}/series?${q}`),
    refetchInterval: q.startsWith('from=') ? false : 30_000,
    placeholderData: (prev) => prev,
  });
export const useUptime = (id: string, days = 90) =>
  useQuery({ queryKey: ['uptime', id, days], queryFn: () => api<UptimeDay[]>('GET', `/api/v1/checks/${enc(id)}/uptime?days=${days}`), refetchInterval: 60_000 });
export const useProbes = (o?: Live) =>
  useQuery({ queryKey: ['probes'], queryFn: () => api<{ probes: ProbeRow[]; hub_url: string }>('GET', '/api/v1/probes'), ...cadence(o, LIVE) });
/** q is a window from useWindow: "range=24h" or "from=…&to=…". */
export const useProbeMetrics = (id: string, q: string, enabled = true) =>
  useQuery({
    enabled,
    queryKey: ['probe-metrics', id, q],
    queryFn: () => api<{ from: number; to: number; points: SysPoint[] | null }>('GET', `/api/v1/probes/${enc(id)}/metrics?${q}`),
    refetchInterval: q.startsWith('from=') ? false : 30_000,
    placeholderData: (prev) => prev,
  });

/** One event of /probes/{id}/live: the agent's metrics, taken at `at` (unix ms, hub clock). */
export interface LivePoint extends Metrics { at: number; age?: number }

/**
 * sysPoint gives a live point the shape of a stored one, with the columns the
 * hub stores (app/recorder.go sysExt), so the charts map both the same way.
 * One sample is its own average and its own peak.
 */
export function sysPoint(m: LivePoint): SysPoint {
  const e = m.ext;
  return {
    t: m.at / 1000, cpu: m.cpu, cpu_max: m.cpu, mem: m.mem_used, mem_total: m.mem_total, disk: m.disk_used, disk_total: m.disk_total,
    rx: m.rx, rx_max: m.rx, tx: m.tx, tx_max: m.tx, load1: m.load1, load5: m.load5, load15: m.load15,
    x: e && {
      cpu_user: e.cpu_user, cpu_system: e.cpu_system, cpu_iowait: e.cpu_iowait, cpu_steal: e.cpu_steal, cpu_irq: e.cpu_irq,
      mem_cache: e.mem_cache, swap_used: m.swap_used ?? 0, swap_total: e.swap_total,
      disk_read: e.disk_read, disk_write: e.disk_write, disk_rops: e.disk_rops, disk_wops: e.disk_wops, disk_util: e.disk_util,
      rx_pkts: e.rx_pkts, tx_pkts: e.tx_pkts, net_err: e.net_err, tcp: m.tcp ?? 0, procs: e.procs, procs_blocked: e.procs_blocked,
    },
  };
}

/** The live window: this many points, a minute at the live rate. */
export const LIVE_POINTS = 60;
/** A tab hidden this long closes its stream, so a forgotten tab does not keep an agent at 1 s; it reopens when shown. */
const LIVE_HIDDEN_MS = 30_000;
/** Pauses before reopening a refused live stream; the last one repeats. */
const LIVE_BACKOFF_MS = [5_000, 10_000, 30_000, 60_000];

/**
 * useLiveMetrics streams a server's host metrics while `on`: the last
 * LIVE_POINTS points, the stream's state, and `now` on the hub's clock,
 * ticking every second so the time axis slides between points. `slow` is
 * an agent that sent at most one point in the last 5 s: it predates live
 * mode and keeps its usual rate.
 */
export function useLiveMetrics(id: string, on: boolean) {
  const [points, setPoints] = useState<SysPoint[]>([]);
  const [state, setState] = useState<'connecting' | 'open' | 'lost' | 'failed'>('connecting');
  const [opened, setOpened] = useState(0);
  const [arrivals, setArrivals] = useState<number[]>([]);
  const [awake, setAwake] = useState(true);
  const [tick, setTick] = useState(() => Date.now());
  // The hub's clock minus ours: points are stamped by the hub, and a browser
  // a few seconds behind would draw the newest ones past the axis end.
  const skew = useRef(0);

  useEffect(() => {
    if (!on) return;
    let timer: number | undefined;
    const check = () => {
      window.clearTimeout(timer);
      if (document.visibilityState === 'hidden') timer = window.setTimeout(() => setAwake(false), LIVE_HIDDEN_MS);
      else setAwake(true);
    };
    check();
    document.addEventListener('visibilitychange', check);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', check);
    };
  }, [on]);

  useEffect(() => {
    if (!on || !awake) return;
    setPoints([]);
    setArrivals([]);
    setState('connecting');
    const url = `/api/v1/probes/${enc(id)}/live`;
    let es: EventSource | undefined;
    let retry: number | undefined;
    let probe: AbortController | undefined;
    let fails = 0; // CLOSED streams in a row, reset by the first point
    let dead = false;
    const connect = () => {
      es = new EventSource(url);
      es.onopen = () => {
        setState('open');
        setOpened(Date.now());
      };
      es.onmessage = (ev) => {
        let m: LivePoint;
        try {
          m = JSON.parse(ev.data);
        } catch {
          return;
        }
        fails = 0;
        const now = Date.now();
        if (!m.age || m.age < 2) skew.current = m.at - now;
        setState('open');
        const p = sysPoint(m);
        setPoints((ps) => [...ps.filter((x) => x.t !== p.t), p].sort((a, b) => a.t - b.t).slice(-LIVE_POINTS));
        setArrivals((a) => [...a.filter((x) => x > now - 10_000), now]);
      };
      // EventSource retries a dropped connection by itself (CONNECTING). A
      // CLOSED one was refused (a proxy's 502 while the hub restarts, or a
      // real 401/403/404): reopen it with backoff, and give up loudly only
      // after 3 refusals in a row or when a plain request says it is permanent.
      es.onerror = () => {
        if (es?.readyState !== EventSource.CLOSED) {
          setState('lost');
          return;
        }
        es.close();
        fails++;
        setState(fails >= 3 ? 'failed' : 'lost');
        probe = new AbortController();
        fetch(url, { signal: probe.signal })
          .then((r) => {
            probe?.abort(); // only the status matters; do not hold a stream open
            if (dead) return;
            if ([401, 403, 404].includes(r.status)) {
              setState('failed');
              return;
            }
            retry = window.setTimeout(connect, LIVE_BACKOFF_MS[Math.min(fails, LIVE_BACKOFF_MS.length) - 1]);
          })
          .catch(() => {
            if (dead) return;
            retry = window.setTimeout(connect, LIVE_BACKOFF_MS[Math.min(fails, LIVE_BACKOFF_MS.length) - 1]);
          });
      };
    };
    connect();
    const iv = window.setInterval(() => setTick(Date.now()), 1000);
    return () => {
      dead = true;
      es?.close();
      probe?.abort();
      window.clearTimeout(retry);
      window.clearInterval(iv);
    };
  }, [id, on, awake]);

  const slow = state === 'open' && tick - opened >= 5000 && arrivals.filter((x) => x > tick - 5000).length <= 1;
  return { points, state, slow, now: tick + skew.current };
}

export const useSparklines = () =>
  useQuery({ queryKey: ['sparklines'], queryFn: () => api<Record<string, Spark>>('GET', '/api/v1/sparklines'), refetchInterval: 60_000 });
export type IncidentList = { open: Incident[] | null; history: Incident[] | null };
/** The hub returns up to this many past incidents per request; older ones come with ?before=. */
export const INCIDENT_PAGE = 100;
export const useIncidents = () =>
  useQuery({ queryKey: ['incidents'], queryFn: () => api<IncidentList>('GET', '/api/v1/incidents'), refetchInterval: LIVE });
export const useSettings = () => useQuery({ queryKey: ['settings'], queryFn: () => api<Settings>('GET', '/api/v1/settings') });
export const useRollout = () =>
  useQuery({ queryKey: ['rollout'], queryFn: () => api<Rollout>('GET', '/api/v1/agents/rollout'), refetchInterval: 10_000 });
export const useRemnawave = (o?: Live) =>
  useQuery({ queryKey: ['remnawave'], queryFn: () => api<RemnawaveView>('GET', '/api/v1/remnawave'), ...cadence(o, 30_000) });
export const useBridges = (o?: Live) =>
  useQuery({ queryKey: ['bridges'], queryFn: () => api<BridgeView>('GET', '/api/v1/bridges'), ...cadence(o, 30_000) });
/** q is a window from useWindow. */
export const useRemnawaveUsers = (q: string, enabled = true) =>
  useQuery({
    enabled,
    queryKey: ['rw-users', q],
    queryFn: () => api<{ from: number; to: number; nodes: Record<string, { t: number; avg: number; min: number; max: number }[]> }>('GET', `/api/v1/remnawave/users?${q}`),
    refetchInterval: q.startsWith('from=') ? false : 60_000,
    placeholderData: (prev) => prev,
  });
export const useInvites = (enabled = true) =>
  useQuery({ enabled, queryKey: ['invites'], queryFn: () => api<{ invites: Invite[] | null }>('GET', '/api/v1/checkers/invites'), refetchInterval: 30_000 });
export interface ApiToken {
  id: string; name: string; points: 'checkers' | 'checkers+hub'; concurrent: number; per_hour: number;
  secrets: boolean; created: string; last_used?: string;
}
export interface ApiTokenCreated { token: string; item: ApiToken }
export const useApiTokens = () => useQuery({ queryKey: ['api-tokens'], queryFn: () => api<{ items: ApiToken[] }>('GET', '/api/v1/api-tokens') });
export const useUsers = () => useQuery({ queryKey: ['users'], queryFn: () => api<User[]>('GET', '/api/v1/users') });
export const useStatusPages = () => useQuery({ queryKey: ['status-pages'], queryFn: () => api<StatusPage[]>('GET', '/api/v1/status-pages') });

export const STATUS_RELAY_STATE_KEY = ['status-relay-state'];
export const useStatusRelayState = (enabled = true) =>
  useQuery({ enabled, queryKey: STATUS_RELAY_STATE_KEY, queryFn: () => api<StatusRelayState>('GET', '/api/v1/status-relay/state'), refetchInterval: 10_000 });
export const testStatusRelay = () => api<StatusRelayState>('POST', '/api/v1/status-relay/test');

/** useApiMutation runs a write and refreshes everything that may have changed. */
export function useApiMutation<TBody, TOut = unknown>(method: string, path: (b: TBody) => string, body?: (b: TBody) => unknown) {
  const qc = useQueryClient();
  return useMutation<TOut, ApiError, TBody>({
    mutationFn: (b) => api<TOut>(method, path(b), body ? body(b) : undefined),
    onSuccess: () => qc.invalidateQueries(),
  });
}

/** remnawave.abuse: the antifraud by client addresses. Empty fields take the hub's defaults. */
export interface AbuseThreshold { k?: number; n?: number; hold?: string }
export interface AbuseRule {
  mode?: 'off' | 'notify' | 'ban'; window?: string; notify?: AbuseThreshold; ban?: AbuseThreshold;
  cooldown?: string; retention?: string; ipv4_prefix?: number; allow_users?: number[]; allow_tags?: string[];
}
export interface AbuseUser { id: number; username?: string; telegram_id?: number; limit: number; status?: string; tag?: string }
export interface AbuseEvent { at: string; user: number; username?: string; action: string; now: number; day: number; limit: number; nodes: string[]; error?: string }
export interface AbuseRow {
  user: AbuseUser; limit: number; now: number; addrs?: number; day: number; nodes: string[] | null; level: 'ok' | 'notify' | 'ban';
  since?: string; banned_at?: string; ban_failed?: boolean; last_event?: AbuseEvent;
}
export interface AbuseView {
  coverage: { mode: string; at?: string; nodes: number; answered: number; error?: string; users: number };
  rows: AbuseRow[];
  ipv4_prefix?: number;
}
export interface AbuseSeen { user: number; prefix: string; first: string; last: string; nodes: string[]; network?: string; asn?: string; org?: string }
export interface AbuseUserView { user: AbuseUser; state: { level?: string; notify_since?: string; banned_at?: string; ban_failed?: boolean }; addresses: AbuseSeen[]; events: AbuseEvent[] }

export const useAbuse = () => useQuery({ queryKey: ['abuse'], queryFn: () => api<AbuseView>('GET', '/api/v1/abuse'), refetchInterval: 30_000 });
export const useAbuseUser = (id: number | null) =>
  useQuery({ enabled: id != null, queryKey: ['abuse', id], queryFn: () => api<AbuseUserView>('GET', `/api/v1/abuse/${id}`) });

/** remnawave.trials: a repeat trial on a device another account already had. */
export interface TrialProfile { devices: number; traffic_gb: number; days: number }
export interface TrialsRule {
  mode?: 'off' | 'notify' | 'disable'; profiles?: TrialProfile[]; tolerance?: string; recent?: string; interval?: string;
  ignore_over?: number; spare_paid?: boolean;
}
export interface TrialCase {
  at: string; trial: number; previous: number; hash: string; others: number; platform?: string; model?: string; os?: string;
  device_at: string; action: 'notify' | 'disable' | 'disable_failed' | 'spared' | 'already_disabled' | ''; error?: string; trial_name?: string; previous_name?: string;
}
export interface TrialsView { mode: string; at?: string; error?: string; cases: TrialCase[] }
export interface TrialDevice {
  user: number; username: string; status: string; hwid: string; platform?: string; os?: string; model?: string; user_agent?: string; ip?: string; created: string;
}
export interface TrialHwidView { hash: string; devices: TrialDevice[] }
export interface TrialPreview { profile: TrialProfile; users: number }

export const useTrials = () => useQuery({ queryKey: ['trials'], queryFn: () => api<TrialsView>('GET', '/api/v1/trials'), refetchInterval: 30_000 });
export const useTrialHwid = (hash: string | null) =>
  // One read walks every device page of the panel: keep it a minute, not per focus.
  useQuery({ enabled: !!hash, queryKey: ['trials', 'hwid', hash], queryFn: () => api<TrialHwidView>('GET', `/api/v1/trials/hwid/${hash}`), staleTime: 60_000, refetchOnWindowFocus: false });

/** The TSPU tab: watched addresses reached the whole way from chosen probes. */
export type BanMode = 'ssh' | 'tls' | 'http' | 'banner' | 'connect';
export type BanState = 'open' | 'blackhole' | 'refused' | 'dpi' | 'freeze' | 'error' | 'unsupported' | 'unknown';
export type BanVerdict = 'open' | 'banned' | 'partial' | 'down' | 'unknown';
export interface BanTarget {
  id?: number; address: string; port?: number; label?: string; note?: string; tags?: string[]; enabled: boolean;
  mode: BanMode; sni?: string; hello?: string; path?: string; min_bytes?: number; stall_ms?: number; host_key?: string; send?: string; timeout?: string;
  probes?: string[]; control?: string[]; control_mode?: 'same' | 'ping' | 'tcp'; control_port?: number;
  every?: string; at?: string; attempts?: number; gap?: string;
  notify?: 'both' | 'unban' | 'ban' | 'none'; created_at?: string;
}
export interface BanPoint {
  probe: string; name?: string; control?: boolean; state: BanState; stage?: string; reason?: string; error?: string;
  ms?: number; bytes?: number; info?: string; at: string; since: string; attempt?: number;
}
export interface BanRow extends BanTarget { verdict: BanVerdict; since?: string; last_run?: string; next?: string; running?: boolean; points: BanPoint[] }
export interface BanSettings {
  paused?: boolean; concurrency?: number; keep_days?: number; probes?: string[]; control?: string[];
  confirm?: boolean; confirm_after?: string; digest?: string;
}
export interface BanEvent { at: string; from: BanVerdict; to: BanVerdict; changes: { Probe: string; Name: string; From: BanState; To: BanState }[] | null }
export interface BanResult { at: string; probe: string; state: BanState; stage?: string; ms?: number; bytes?: number }
export const useBans = () => useQuery({ queryKey: ['bans'], queryFn: () => api<{ settings: BanSettings; targets: BanRow[] }>('GET', '/api/v1/bans'), refetchInterval: 10_000 });
export const useBanHistory = (id: number | null, days = 30) =>
  useQuery({ enabled: id != null, queryKey: ['bans', 'history', id, days], queryFn: () => api<{ events: BanEvent[]; results: BanResult[] }>('GET', `/api/v1/bans/${id}/history?days=${days}`) });

// Central firewall (Firewall page).
export interface ProbeFirewall { enabled: boolean; categories?: string[]; log_only_ports?: number[]; allow?: string[] }
export interface FirewallCounter {
  set: string; packets: number; bytes: number; log_packets: number; log_bytes: number;
  out_packets?: number; out_bytes?: number; out_log_packets?: number; out_log_bytes?: number;
}
export interface FirewallAgentStatus { version?: string; applied: boolean; error?: string; reverted?: string; counters?: FirewallCounter[] }
export interface FirewallState { enabled: boolean; want?: string; status?: FirewallAgentStatus; at?: string; unsupported?: boolean; ready?: string }
export interface FwCategory { id: string; name: string; note?: string; enabled: boolean; action: 'drop' | 'log'; all_ports?: boolean; urls?: string[]; asns?: string[]; cidrs?: string[]; except?: string[];
  dir?: 'in' | 'out' | 'both'; ports?: number[]; match?: string;
}
export interface FirewallSettings {
  paused?: boolean; categories: FwCategory[]; every?: string; max_change?: number; allow?: string[];
  log_only_ports?: number[]; confirm_seconds?: number;
}
export interface FwSource { source: string; count: number; error?: string; except?: boolean; dropped?: number }
export interface FwList {
  v4: number; v6: number; updated?: string; tried?: string; next?: string; sources?: FwSource[];
  dropped: { reserved?: number; own?: number; allowed?: number; too_wide?: number; excepted?: number }; error?: string;
}
export interface FwServer { id: string; name: string; region?: string; online: boolean; managed?: boolean; config?: ProbeFirewall; state?: FirewallState }
export interface FirewallView {
  settings: FirewallSettings; lists: Record<string, FwList>; servers: FwServer[] | null; own_count: number;
  defaults: FwCategory[]; log_only_default: number[];
}
export interface FwUpdate { category: string; taken: boolean; count: number; error?: string }
export const useFirewall = () => useQuery({ queryKey: ['firewall'], queryFn: () => api<FirewallView>('GET', '/api/v1/firewall'), refetchInterval: 15_000 });
