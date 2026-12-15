# netwatch

A small home-network watcher for a UniFi Express router. It runs every 5 minutes from a laptop (systemd user timer) and sends alerts to Signal "Note to Self" through [signal-cli](https://github.com/AsamK/signal-cli).

It alerts on:

- a device that has never been seen on the network before
- a watched host (server, switch, access point) that stops responding, and when it comes back
- DHCP reservation, firmware or gateway config changes
- the router's SSH key disappearing (UniFi firmware updates sometimes wipe it)

It also keeps a git history of the network's slow-changing state (reservations, devices, clients, gateway config) and copies the console's automatic backups.

## Design

- **Read-only on the router, nothing installed there.** One SSH call per check pipes `collect.py` into the router's own Python. It reads the dnsmasq config and leases, the neighbour table and the UniFi database, pings the watched hosts, and prints one JSON object. Firmware updates can't break it, except by removing the SSH key.
- **Secrets stay off the laptop's history.** `collect.py` drops secret-looking fields (keys, passwords, PSKs) before anything leaves the router. The copied `.unf` backups do contain secrets, so they are `chmod 600` and excluded from git.
- **Only runs at home.** Each check first confirms the gateway's MAC address, so the timer does nothing on other networks.
- **No lost alerts.** Messages go into an outbox and are retried on the next run if signal-cli is busy or offline.

## Commands from Signal

Send `ux status`, `ux who`, `ux find <text>`, `ux wake` or `ux quiet` to yourself in Signal. Within a minute the laptop runs the command and replies with the output. Commands are matched against an allowlist and never reach a shell, only your own Note to Self messages count, and commands older than 10 minutes are ignored. `ux wake` sends Wake-on-LAN from the router. The laptop running netwatch has to be awake and on the home network.

## Local commands

```
ux                 ssh into the router
ux who             devices on the network now
ux find <text>     search known clients by name, IP, MAC or vendor
ux wake [name|MAC] Wake-on-LAN, sent from the router
ux quiet [off]     pause down alerts for the server until it is next up
ux status          watched hosts, last check, recent changes
ux log             history of network changes
ux test-alert      send a test Signal message
```

## Setup

1. Key-based SSH to the router as root (`ssh-copy-id root@<router>`), and console SSH enabled.
2. signal-cli linked to your account, with a `sig me <text>` wrapper in `~/.local/bin` that sends to Note to Self.
3. `cp config.example.json config.json` and fill in the router, the gateway MAC and the hosts to watch: `[name, ip, mac or null, checks in a row before alerting]`. The MAC is only needed for Wake-on-LAN.
4. A `ux` wrapper on your PATH: `exec python3 /path/to/netwatch.py "$@"`.
5. Two systemd user services with timers: `netwatch.py check` every 5 minutes, and `netwatch.py signal-poll` every minute if you want Signal commands. Both are `Type=oneshot`.

Written for a UniFi Express (UniFi OS, Python 3.9 on the router). Other UniFi gateways keep their files in similar places, but the paths in `collect.py` may need changing.

## History

Published in December 2026 from the copy that has run on my home network since 2026-11-30, with site-specific settings moved into `config.json`.

## License

MIT (see `LICENSE`).
