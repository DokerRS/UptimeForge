/**
 * Client presets for fetching a subscription. Panels (Remnawave, Marzban,
 * 3x-ui) pick the format and the host list by User-Agent: Happ and INCY get
 * Xray JSON with balancers, v2rayN and Streisand a list of links. Clash YAML
 * and sing-box JSON are not formats the hub reads, so there are no presets
 * for them.
 *
 * The versions and builds are the most used ones among real clients of a
 * Remnawave panel as of 2026-12-19; the device headers follow what the apps
 * send. Edit them here when the apps move on.
 */
export interface UAPreset {
  value: string;
  label: string;
  group: 'happ' | 'incy' | 'other';
  ua: string;
  /** The panel answers it with a list of links, not Xray JSON (no balancers). */
  links?: boolean;
  /** Device headers the app sends with it; they replace these keys in the check's headers. */
  headers?: Record<string, string>;
}

const ios = { 'x-device-os': 'iOS', 'x-ver-os': '27.2', 'x-device-model': 'iPhone18,2' };
const android = { 'x-device-os': 'Android', 'x-ver-os': '16', 'x-device-model': 'Pixel 9' };

export const uaPresets: UAPreset[] = [
  { value: 'happ-ios', group: 'happ', label: 'Happ 6.6.0 · iOS', ua: 'Happ/6.6.0/ios/2612071357505', headers: ios },
  { value: 'happ-android', group: 'happ', label: 'Happ 4.13.0 · Android', ua: 'Happ/4.13.0/Android/17957588301671773547', headers: android },
  { value: 'happ-android-48', group: 'happ', label: 'Happ 4.8.0 · Android', ua: 'Happ/4.8.0/Android/17921395329952009531', headers: android },
  { value: 'happ-tv', group: 'happ', label: 'Happ 4.8.0 · Android TV', ua: 'Happ/4.8.0/AndroidTV/17921395329952009531', headers: { ...android, 'x-device-model': 'Chromecast' } },
  { value: 'happ-windows', group: 'happ', label: 'Happ 4.8.17 · Windows', ua: 'Happ/4.8.17/Windows/2612041652507', headers: { 'x-device-os': 'Windows', 'x-ver-os': '10.0.26100', 'x-device-model': 'PC' } },
  { value: 'happ-macos', group: 'happ', label: 'Happ 4.8.11 · macOS', ua: 'Happ/4.8.11/macOS/2611261247504', headers: { 'x-device-os': 'macOS', 'x-ver-os': '26.2', 'x-device-model': 'Mac' } },
  { value: 'happ-catalyst', group: 'happ', label: 'Happ 6.6.0 · Mac (App Store)', ua: 'Happ/6.6.0/macos catalyst/2612071400547', headers: { 'x-device-os': 'macOS', 'x-ver-os': '26.2', 'x-device-model': 'Mac' } },
  { value: 'incy-ios', group: 'incy', label: 'INCY 2.7.9 · iOS', ua: 'INCY/2.7.9/ios CFNetwork/3896.200.61 Darwin/27.2.0', headers: ios },
  { value: 'incy-android', group: 'incy', label: 'INCY 4.0.6 · Android', ua: 'INCY/4.0.6/android Dalvik/2.1.0', headers: android },
  { value: 'v2rayn', group: 'other', label: 'v2rayN 7', links: true, ua: 'v2rayN/7.0' },
  { value: 'streisand', group: 'other', label: 'Streisand', links: true, ua: 'Streisand/1.0' },
];

/** presetFor finds the preset a user agent came from, if any. */
export function presetFor(ua?: string): UAPreset | undefined {
  return ua ? uaPresets.find((p) => p.ua === ua) : undefined;
}
