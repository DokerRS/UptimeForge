# Publishing status pages through a relay

## Why

The hub often lives where it should not be reachable from the internet: at home behind NAT, in an office network. Its public status pages still have to be reachable by customers. The **status relay** is a small public server (image `intoxxx/uptimeforge-status`) that serves the same status page and JSON as the hub. The hub **pushes** its pages **outward**; nothing is opened on the router and nothing on the hub listens for the relay.

```
hub (home, NAT) --HTTPS PUT, HMAC-signed--> Caddy :443 --> relay 127.0.0.1:8080 <-- visitors
```

## How it works

- Every interval the hub builds each published page (the same builder as `/api/public/status/<slug>`) and sends a signed `PUT /api/relay/status/<slug>`. The signature is an HMAC-SHA256 over the time, the method, the slug and the body, keyed with the shared secret.
- A page that has not changed is sent again anyway as a **heartbeat**, so the relay can tell "nothing changed" from "the hub is gone".
- The relay keeps only the last snapshot of each page (in `/data/status.json`, across restarts). Without a push for `UF_STATUS_STALE` (3 minutes by default) the page is marked **stale** (counted from when the relay received it, across relay restarts too): the public page shows a grey banner "Data from <time> — the source is not answering" at the top, mutes the overall status box to grey and keeps the last known statuses below; the JSON carries `relay: {received, stale}`.
- A page deleted on the hub (or dropped from the published list) is removed from the relay with a signed `DELETE`.
- Pages are pushed one after another. `409` (not newer than the last push), `503`, `408` and `429` are retried at the next interval, not treated as alerts.

## Run the relay

Follow [deploy/status-relay/README.md](../deploy/status-relay/README.md): Docker Compose, a Caddy example, every setting. It is not repeated here.

## Settings on the hub

*Settings → Status pages → Publish through a relay* (or `status_relay` in `config.yaml`, which makes the section read-only in the UI):

| Field | Meaning |
|---|---|
| `url` | The relay base address, `https://status.example.com` (http only to localhost). |
| `secret` | The secret shared with the relay, at least 32 bytes. Masked in the UI and the API; leave it empty to keep the saved one. |
| `pages` | Slugs to publish. Empty: every status page. |
| `interval` | How often to push, 10s to 2m (default 30s). |

The **Test** button pushes every page now and shows the result per page. The table under the card shows the last successful push and the last error for each page: network, page build, or the relay answer (401 signature/secret, 403 hub address not allowed, 409 replay, 413 too large, 507 page limit, 408/429/503 temporary).

```yaml
status_relay:
  url: https://status.example.com
  secret: "<64 hex characters>"
  pages: [main]
  interval: 30s
```

## Limits

- At most **100 pages** on a relay; a page snapshot is at most **1 MiB** (413 above that).
- Page slugs are `a-z`, `0-9` and `-`; a malformed slug is answered `404` by the relay and by the hub public route.

## Security notes

- Make the secret with `openssl rand -hex 32` (at least 32 bytes). Without it nobody can create, change or delete a page.
- Set the relay `UF_STATUS_PUSH_FROM` to the hub public egress address and keep the same address in the Caddy `remote_ip` rule. Never put the proxy own address there.
- Keep `8080` on loopback behind the proxy; the relay trusts `X-Forwarded-For` only from its trusted proxies.
- Point the hub at a **non-CDN origin**: behind a CDN every push comes from the CDN addresses and the allowlist cannot tell the hub from anyone else.
- **IPv6 egress:** if the relay name has an AAAA record and the hub host has IPv6, pushes can leave from the hub IPv6 address and be refused. Either publish no AAAA record for the relay name, or add the hub IPv6 /64 to `UF_STATUS_PUSH_FROM` and to the Caddy rule.
- The secret never appears in logs, errors or API answers.

## Operational notes

- Turning the relay off, or changing its URL, does **not** remove the pages from the old relay: they stay there and become stale. Delete its volume or the pages yourself if that matters.
- The interval must stay at 2 minutes or less, and the relay `UF_STATUS_STALE` must stay above the interval plus 2 minutes. The default 3m fits intervals up to about 1m; raise it if you push every 2m.
- Pushes of one page need strictly increasing times: after the hub clock steps backwards a page may answer `409` until the clock catches up. Keep the hub clock in sync.
- A change of the hub egress address must be copied to `UF_STATUS_PUSH_FROM` and the Caddyfile.
- Losing the relay volume only empties the pages until the next push.
