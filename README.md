# Threat Map

A map of the traffic your own firewall and servers already block. Self-hosted, with your data staying on your machine.

![Blocked traffic arriving at two shielded edges](docs/screenshot.png)

- Reads **pfSense** filter logs, **Snort** alerts, **ufw and nftables** drops, **fail2ban** bans and failed **SSH** logins.
- Grades each event with rules you can read and change (`rules.yaml`). No scoring by a language model.
- Replays the last 15 minutes, hour or day.
- Leaves out your own addresses, and can hide full addresses on the server before you share the page.
- Loads nothing from other sites.

## Look at it first

```sh
cd web && python3 -m http.server 8088    # then open http://127.0.0.1:8088
```

With no API beside it, the page shows sample data and says so.

## Show your own traffic

```sh
cp .env.example .env       # set your city-level location, public addresses and log files
docker compose --profile logs up -d --build
```

Then open http://127.0.0.1:8088 without `?demo`. New log lines appear within about ten seconds.

`SHIP` in `.env` lists the files to follow as `EDGE:STREAM:FILE`, separated by spaces. For example, a home firewall that sends syslog to this machine plus the machine's own SSH log:

```sh
SHIP=house:pfsense:/logs/pfsense.log vps:auth:/logs/auth.log
```

**Countries and cities** need the free [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) databases. Put `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` in `geoip/`. Without them the tables still fill, but events have no place on the map.

## Before anyone else can see it

There is no login. The page is bound to this machine until you change `docker-compose.yml`. Set `THREAT_MAP_ENFORCE_PRIVACY=true` first: full addresses, cities and exact coordinates are then removed on the server.

## What it does not tell you

It shows what was blocked, not what got through. A country is where an address is registered, which says little about who is behind it.
