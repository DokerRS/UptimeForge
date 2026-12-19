# Firewall: getting a server ready and turning it on

[Русская версия](firewall.ru.md)

The hub keeps blocklist categories (abuse, government networks, scanners, your own lists, outgoing templates such as BitTorrent or SMTP 25) and sends each server that has the firewall turned on the categories it takes. The agent on the server puts them into **its own nftables table, `inet uptimeforge_fw`**, and touches nothing else: not the host's rules, not Docker's, not an SSH allowlist.

Nothing happens on a server until its firewall is turned on in the hub. Getting it ready only gives the agent what it needs.

## What the agent needs

| | |
|---|---|
| Agent | **0.8.2 or newer**: older ones have no `nft` in the image or do not report readiness |
| `nft` | in the Docker image from 0.8.2; on a systemd install, the host's `nftables` package |
| Privilege | `CAP_NET_ADMIN`, and nothing else |
| Kernel | nf_tables (any current distribution). BitTorrent signatures use inner-header payload (`@ih`, Linux 5.16+); on an older kernel the agent finds the payload from the TCP/UDP header instead and says so ("ready, kernel < 5.16") |

**The hub's agent updates do not do this.** They replace the agent binary inside the container. The image, so `nft`, and the container's privileges stay as they were installed. An agent installed before 0.8.2 has to be set up once more, as below.

## A new server

The install commands the hub shows for a server (Servers → add, or the token's install panel) already carry everything: the 0.8.2+ image, `user: "0:0"`, `cap_add: [NET_ADMIN, DAC_OVERRIDE]` for Docker, and `AmbientCapabilities=CAP_NET_ADMIN` for systemd. A checker, a proxy probe and an invite (a volunteer's checker) get no privilege, since they never get a firewall.

## An existing Docker agent

In `/opt/uptimeforge-agent/compose.yml` (or wherever its compose file is):

1. Set the image to 0.8.2 or newer: `image: intoxxx/uptimeforge-agent:0.8.2`.
2. Under `cap_drop: [ALL]`, add two lines:

   ```yaml
       user: "0:0"
       cap_add: [NET_ADMIN, DAC_OVERRIDE]
   ```

   Docker gives an added capability to root only, so the agent runs as root with every capability dropped except these two. `NET_ADMIN` is for nft. `DAC_OVERRIDE` lets root use the `/state` volume, which is owned by the image's unprivileged user.
3. Recreate the container:

   ```sh
   cp compose.yml compose.yml.bak
   docker compose pull && docker compose up -d
   docker logs --tail 20 uptimeforge-agent            # "connected to hub"
   docker exec uptimeforge-agent nft list tables      # lists tables: nft works
   ```

Rollback: `cp compose.yml.bak compose.yml && docker compose up -d`.

**A host that cannot pull from Docker Hub** gets the image over SSH from one that can:

```sh
docker save intoxxx/uptimeforge-agent:0.8.2 | gzip -1 | ssh root@HOST 'gunzip | docker load'
```

Then run step 3 without `docker compose pull`.

## An existing systemd agent

```sh
apt-get install -y nftables          # if `command -v nft` finds nothing
mkdir -p /etc/systemd/system/uptimeforge-agent.service.d
cat > /etc/systemd/system/uptimeforge-agent.service.d/10-firewall.conf <<'EOF'
[Service]
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
EOF
systemctl daemon-reload && systemctl restart uptimeforge-agent
journalctl -u uptimeforge-agent -n 20                # "connected to hub"
```

The agent keeps running as the unprivileged `uptimeforge` user. To check that it may use nft:

```sh
systemd-run --quiet --wait --pipe --uid=uptimeforge -p AmbientCapabilities=CAP_NET_ADMIN nft list tables
```

Rollback: delete the drop-in, then `systemctl daemon-reload && systemctl restart uptimeforge-agent`.

## Checking readiness

The **Firewall** page shows every server's state. An agent checks on connecting, without changing anything:

| State | Meaning | What to do |
|---|---|---|
| ready, off | nft works, nothing is in force | turn it on when you want |
| ready, off (kernel < 5.16) | the same; BitTorrent signatures match from the TCP/UDP header (TCP only for 20- and 32-byte headers, which covers Windows, Linux and macOS) | nothing |
| no nft | no `nft` binary | Docker: image 0.8.2+; systemd: `apt-get install nftables` |
| no permission (NET_ADMIN) | nft runs but may not talk to the kernel | Docker: `user` and `cap_add` above; systemd: the drop-in above |
| refused (UF_NO_FIREWALL) | the server's owner opted out | remove `UF_NO_FIREWALL=1` if that is wrong |
| old agent, update it | the agent does not know the firewall | wait for the hub's update, or recreate the container |
| off, with no readiness | the agent is older than 0.8.2 | as for "old agent" |

## Turning it on

1. **Settings → Allow**: addresses no category may ever cover, on any server, incoming or outgoing: your own servers, home and office addresses, the panel. The hub already leaves out the addresses of its agents and of the panel's nodes; the allow list is for the rest (secondary IPs, egress addresses, admins).
2. **Categories**: start with "only count" (`log`). Hits show in the counters and nothing is dropped. Switch a category to "block" once the counts look right.
3. **Servers**: the switch on a server's row, or select several and turn them on at once. The agent checks the rules (`nft -c`), swaps them in in one transaction and reports "applied".

Safety nets:

- **Auto-revert**: if the agent cannot reach the hub within `confirm_seconds` (default 60) after a change, it removes its table.
- **Port 443** (Settings → log-only ports): only scanners and government networks are dropped there; other categories are only counted.
- **The hub's own address** always passes, whatever the lists say.

## Turning it off

- The switch on the server's row: the agent deletes its table.
- Everywhere at once: Settings → pause.
- By hand on the server: `nft delete table inet uptimeforge_fw`. While the firewall stays on in the hub, the agent reports the table gone and puts it back the next time the hub sends the firewall (a list update, a change, a reconnect, a reboot). So turn it off in the hub first, or start the agent with `UF_NO_FIREWALL=1`.
