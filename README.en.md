# Aegis — a server watchman

[Русский](README.md)

Aegis runs at the OS level next to any hosting panel (or none) and never touches
the panel's config. It reads sshd and website access logs, sees every visitor,
explains in plain words who they are, and bans suspicious addresses through its
own nftables table.

- **Sensors:** sshd from journald or auth.log; access logs of all sites (combined format).
- **Risk score** 0–100 per address with weighted reasons: SSH brute force,
  `/.env`/`/.git` probes, WordPress `xmlrpc.php` brute force, fake Googlebot
  (reverse + forward DNS), request rate, 404 bursts. Points decay over time.
- **Enforcer:** nftables sets with timeouts — bans expire even if the agent dies.
  Escalation 10 min → 1 h → 1 day → 1 week.
- **Panel:** summary, live visitor feed (SSE), address card, bans, SSH. Dark/light, mobile.
- **Site API:** sites report failed logins/signup bots and ask for an address's score — [docs/API.md](docs/API.md).

Safety: starts in **observe mode** (records "would ban" only); the owner can't be
banned (allowlist checked twice, the installer adds the current SSH client);
`aegis panic` removes every Aegis rule instantly; nothing leaves the server by default.

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o aegis ./cmd/aegis
sudo ./aegis report -since 24h -c /dev/null   # read-only report, installs nothing
sudo ./aegis install                          # systemd, observe mode
aegis status
sudo aegis uninstall -purge                   # back to the original state
```

Config: `/etc/aegis/aegis.toml` ([example](deploy/aegis.toml), comments in Russian).
Rollback of every step: [docs/ROLLBACK.md](docs/ROLLBACK.md). License: AGPL-3.0.
Learning from past attacks (v0.5 shadow mode done, v0.6–v0.7 planned; in Russian): [docs/LEARNING.md](docs/LEARNING.md).

## v0.3

Mode switch in the panel (enforce only from an allowlisted address, with
confirmation), subnet bans (three banned addresses in one /24 within a day),
per-site AI-crawler rules in nginx (allow / slow 30 rpm / close 1 rpm; http-level
`limit_req`, site configs untouched, every apply goes through `nginx -t` with
rollback, enabled separately with `aegis nginx-enable`), country and ASN from
DB-IP Lite (CC BY 4.0, off by default), admin audit log, signed webhooks, weekly
report and a health screen.
