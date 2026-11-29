# Checks API

Run a one-off check of a target from UptimeForge's check points (checker agents, optionally the hub) and read the answers as they arrive. Create a token in **Settings → API**.

Three endpoints, all under `/api/v1/public/`:

| Method | Path | What it does |
| --- | --- | --- |
| `GET` | `/locations` | Lists the check points the token may use |
| `POST` | `/detect` | Tells what a target is and which points could check it |
| `POST` | `/checks` | Runs the check and streams one line per point |

In the examples below `$HUB` is the address of your hub, for example `https://uptime.example.com`, and `$TOKEN` is your token.

## Authentication

Every request carries the token:

```
Authorization: Bearer uf_…
```

- A token is `uf_` and 43 characters. It is shown **once**, when it is created; the hub keeps only its SHA-256. Lost tokens cannot be recovered: revoke and create a new one.
- A token opens these three routes and nothing else. A browser session and `UF_ADMIN_TOKEN` do not open them, and a token does not open the rest of the API.
- A missing, malformed, unknown or revoked token is answered with `401`.
- Request bodies are never written to the hub's logs.

A token has these settings (Settings → API):

| Setting | Default | Meaning |
| --- | --- | --- |
| `points` | `checkers` | `checkers`: checker agents only. `checkers+hub`: the hub's own probe too. |
| `concurrent` | 3 (1 to 20) | Runs the token may have going at once. |
| `per_hour` | 60 (1 to 10000) | Runs the token may start in any hour (a sliding window). |
| `secrets` | on | Whether the token may run checks that carry secrets (see [Secrets](#secrets)). |

Server agents (`role: server`) and proxy probes are never listed, whatever the token.

## `GET /api/v1/public/locations`

```sh
curl -s -H "Authorization: Bearer $TOKEN" $HUB/api/v1/public/locations
```

```json
{
  "locations": [
    {"id": "p_Qk3x9mB2vT7aLw1Z", "kind": "checker", "country": "ru", "asn": "as12389",
     "isp": "rostelecom", "region": "Moscow", "secrets": true, "online": true,
     "via": {"country": "es", "asn": "as57169", "org": "H2NEXUS LTD", "isp": "h2nexus", "at": "2026-11-28T09:12:44Z"}},
    {"id": "p_f0Lr2YcN8uQd4HsE", "kind": "checker", "country": "de", "asn": "as24940",
     "isp": "hetzner-online", "secrets": false, "online": true}
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | The location id to pass to `/checks`. Opaque and stable; it does not reveal the agent. |
| `kind` | `checker` (a checker agent) or `hub` (the hub's own probe, `checkers+hub` tokens only). |
| `country`, `asn`, `isp`, `region` | Where the point is, as labels: lower case (`ru`, `as12389`, `rostelecom`; `isp` is the operator's name shortened). `region` is optional and written by the owner. |
| `via` | Present when the agent's router sends its foreign traffic through a VPN: the network that foreign services see (country, ASN, org, ISP and the time it was seen in `at`), without any address. `country`/`asn`/`isp` above are the agent's home network. In the UI this reads "Rostelecom, abroad via h2nexus". |
| `secrets` | The point may run checks that carry secrets. Only trusted checkers and the hub do. |
| `online` | The point is connected now. Offline points are listed but are skipped by `"all"`. |

The list is sorted by country, then `isp`, then `id`.

## `POST /api/v1/public/detect`

Says what a target is and which online points could run it, without running anything. It does not count against the limits. It checks the form of the target only: **no address or DNS check is made**, so a private target may list locations here and still be refused by `/checks`. Call `/checks` to find out.

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target": "https://example.com/"}' $HUB/api/v1/public/detect
```

```json
{"type": "http", "display": "https://example.com/", "secret": false,
 "locations": ["p_Qk3x9mB2vT7aLw1Z", "p_f0Lr2YcN8uQd4HsE"]}
```

`secret` says whether running the target carries secrets; if it does, `locations` holds only points that may run such checks (and is empty for a token without `secrets`).

## `POST /api/v1/public/checks`

Body (JSON, at most 16 KiB):

```json
{"target": "https://example.com/", "locations": "all"}
```

- `target`: what to check. The hub works the type out from it: a share link (`vless://`, `vmess://`, `trojan://`, `ss://`), an `http(s)://` URL, a `tg://proxy` link (MTProxy), `host:port` (TCP connect), a bare host such as `1.2.3.4` or `example.com` (ICMP ping) or `tls://host[:port]` (a TLS handshake, port 443 by default, SNI = the host when it is a name). A handshake that completed is `up` even when the certificate does not verify: it answers whether TLS gets through, not whether the certificate is right. Such a line carries the detail `handshake completed, certificate not verified`: the certificate may be a middlebox's (a block page that intercepts TLS), not the server's. Ping, TCP and handshake runs time out after 5 seconds. A handshake that failed on a point is tried again, up to three times in all, before its `down` line is sent: one cut handshake on a lossy line is not a block. A point's line comes after its last try, so a failing one answers up to three timeouts later.
- `locations`: `"all"` (the default when left out) for every online point the token sees that can run the check, or a list of location ids. Each id of a list must be a point the token sees; an unknown id, or a point that may not carry secrets when the check does, is `400`. Offline points named in a list are answered `offline`. When no point is left to run the check (none online, none allowed to carry its secrets), the answer is `400` with `no location can run this check now`.

```sh
curl -sN -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target": "https://example.com/", "locations": "all"}' $HUB/api/v1/public/checks
```

The answer is `200` with `Content-Type: application/x-ndjson`: one JSON object per line, flushed as it is produced (use `curl -N`, or read the stream line by line). The run is cancelled when the client disconnects.

```
{"check":{"type":"http","display":"https://example.com/"},"locations":["p_Qk3x9mB2vT7aLw1Z","p_f0Lr2YcN8uQd4HsE"]}
{"location":"p_f0Lr2YcN8uQd4HsE","status":"up","ms":87,"reason":""}
{"location":"p_Qk3x9mB2vT7aLw1Z","status":"down","reason":"timeout","detail":"context deadline exceeded"}
{"done":true}
```

1. **Header**: `check.type` and `check.display` (the target without any login or token; for a VPN link, the protocol and endpoint only), and `locations`, the ids that will answer.
2. **One line per point**, in the order they answer:
   - `location`: the id.
   - `status`: `up` or `down`.
   - `ms`: latency in milliseconds; absent when there is none.
   - `reason`: a short outcome, empty for a plain success ("timeout", "refused", "tls", ...). When the point gave no answer it is `offline`, `timeout`, `unavailable` or `busy` (see [Limits](#limits)).
   - `detail`: optional, a short error text (at most 120 characters), without the URL the check fetched. The target's secrets, the checker's own address and its DNS resolver are removed from it.
3. **`{"done":true}`** ends a run. If the stream ends without it, the run was cut short.

Every listed location gets exactly one line.

## Limits

Past a limit the answer is `429` with a `Retry-After` header (whole seconds) and nothing runs:

```
HTTP/1.1 429 Too Many Requests
Retry-After: 2
{"error":"too many runs for this token, see Retry-After"}
```

- `concurrent`: runs of this token going at once. `Retry-After` is 2.
- `per_hour`: runs started in the last hour. `Retry-After` is the time until the oldest of them leaves the hour.
- Unknown tokens: ten wrong `uf_` tokens from one address within a minute and every token from that address is answered `429` (`Retry-After: 60`) for the rest of the minute.

Each point also takes at most two public runs at once (from all tokens together; `public_api.point_runs` in the hub's config can lower it to one), so the owner's own checks keep the rest of its slots. A run that finds a point at its limit is not sent there: that point's line is `{"status":"down","reason":"busy"}`, and the rest of the run goes on.

A run whose client stops reading is ended: each line must be taken within 30 seconds.

The limits are checked after the body, the target's form and the locations are validated, but **before** the target's address is checked (see [Refused targets](#refused-targets)). So a run refused for its address still takes one `per_hour` slot while it is refused, and a client over its limit gets `429` rather than `400` for such a target. The counters are kept in the hub's memory; a hub restart forgets the hour.

## Refused targets

A target that would make a check point connect somewhere private is `400`:

- Addresses are checked **after DNS resolution**, and every answer must be public. Refused: private (RFC 1918, `fc00::/7`), loopback, link-local, CGNAT (`100.64.0.0/10`), unspecified, multicast and other special ranges. Hosts spelled as legacy numbers (`2130706433`, `0x7f.1`) and non-ASCII names are refused as well.
- A name that does not resolve is refused the same way. All of these answer one message, `target is not a public address or could not be resolved`, so the API tells nothing about names it cannot see from outside, and no answer repeats the target.
- Before any run, the API refuses a target on the hub's own addresses (its interfaces and where its `public_url` resolves), on any network in the hub's `public_api.deny` list (see [Hub settings](#hub-settings)), on the address the hub sees any check point connect from (whichever points the run asks for, so a refusal does not tell which point that is) and on the public addresses trusted checkers report. This is `400`, like a private target.
- A point's own addresses count as private for it as well: its public address (as the hub and its "what is my address" services see it) and the addresses and networks of its machine (its LAN, its IPv6 prefix). What an untrusted checker reports about itself only holds that point: a run to such an address goes ahead on the other points, and that point's line is `{"status":"down","reason":"refused"}`.
- Redirects are not followed: an `http(s)` check reports the redirect itself as its answer. A `3xx` counts as `up`, like any status from 200 to 399, and the line does not say where it pointed.
- Checker agents (and the hub's own point) check every address again at the moment they connect, so a DNS answer that changes after the check above (DNS rebinding) cannot lead inside either. At that moment every point refuses private addresses, its own, and where the hub's `public_url` resolved (the hub looks it up on its own, at most every 10 minutes). The `public_api.deny` list is checked there only by the hub's own point and trusted checkers: untrusted checkers are never sent it, so for them it holds before the run only.

### Refused types

The `target` string can only describe four kinds of check: HTTP(S), a VPN share link (Xray), MTProxy and TCP. These types are refused for public runs and cannot be asked for: `real-browser` (a browser loads whatever the page asks for, which cannot be confined), `docker`, `system-service`, `pm2`, `tailscale-ping` (they look at the checker's own machine or tailnet), `push` and `manual` (they have no target). Of what a target string can express, two are refused:

- **Hysteria** (`hy2://` and `hysteria2://` links, or a Hysteria transport): `400` with `target host could not be determined`. Hysteria keeps one QUIC client per server for the whole checker process, which a public run could share with the owner's checks.
- **Subscriptions** are not a target type: a subscription URL is read as an ordinary `http(s)` URL and checked as a web page. Pass one config at a time.

A target that is not understood at all (a link of another kind, a `tg://` link that is not MTProxy, text that is neither `host:port` nor a host) is `400` with `target not understood: send a share link (vless://, vmess://, trojan://, ss://, hy2://), an http(s) URL, a tg://proxy link, host:port, a host to ping or tls://host`; that message lists `hy2://` but a Hysteria link is refused as above.

## Secrets

A check **carries secrets** when it needs one: a VPN link or outbound config, an MTProxy secret, a login or password, an `Authorization` header, a token or key in the request, or credentials in the URL.

- Such a check runs only on points with `"secrets": true` (trusted checkers, and the hub with a `checkers+hub` token) and only for a token with `secrets` on.
- A token without `secrets`: the request is `400`.
- `"locations": "all"` then picks only points that may carry secrets; an explicit list naming another point is `400`.
- Secrets are removed from every error text of the stream.

## Which agents can run public checks

A public run is confined: the checker refuses to connect to non-public addresses at the moment it dials, so a DNS rebinding answer or a redirect cannot lead inside. This needs an agent that has the confinement. A point whose agent is too old for it is not asked to run the check and answers `{"status":"down","reason":"unavailable"}`. Update the agents to get answers from them.

## Hub settings

The owner can tune public runs in the hub's `config.yaml` (not in the UI):

```yaml
public_api:
  deny:            # networks no public run may reach, from any point
    - 185.71.64.0/22
    - 203.0.113.10 # a bare address is one host
  point_runs: 2    # public runs one point takes at once: 1 or 2 (default 2)
```

- `deny` takes CIDRs and bare addresses. List the networks of your own servers, and the hub's public address if `public_url` does not resolve to it. The hub's interfaces and the addresses `public_url` resolves to are refused without being listed, but when `public_url` sits behind a CDN (Cloudflare and the like) it resolves to the CDN, not to the hub: the origin's address then belongs here.
- The list goes, with every public run, to the hub's own point and to trusted checkers, which check it again when they connect. Untrusted checkers never see it: for their runs it is checked before the run only, so a name that answers a listed address only later (DNS rebinding) is not caught there.
- `point_runs` is at most 2: an agent runs at most 4 checks on demand at once, and half stay for the owner's own runs.

## Errors

Errors are `{"error": "…"}` with the usual codes: `400` bad body, target, or locations; `401` no valid token; `429` limits; `503` the hub cannot check the token or read its settings right now (try again).
