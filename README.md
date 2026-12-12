# XSS Collaborator

A lightweight, self-hosted **out-of-band (OOB) / blind-XSS catcher** for security
labs and CTFs — a free, Burp-Collaborator-style helper focused on XSS. It serves
injectable JavaScript probes, records every callback (URL, cookies, DOM,
`localStorage`, referrer, user-agent, IP) and logs any raw HTTP hit to a unique
path for pure blind detection. A password-protected dashboard shows everything
in real time.

Written in **pure Python 3 standard library** — no `pip install`, no database
server. One file, run and go.

> ⚠️ **Authorized use only.** This is a tool for testing systems you own or are
> explicitly permitted to assess (training labs, CTFs, your own apps, sanctioned
> engagements). Using it against systems without permission is illegal. You are
> responsible for how you use it.

---

## Features

- 🎯 **XSS probe** — fired payload exfiltrates `location`, `document.cookie`,
  `referrer`, `origin`, user-agent, a DOM snapshot, and `local`/`sessionStorage`.
- 📡 **Blind OOB detection** — any request to `/<unique-id>` is logged, so you
  can confirm injection even when no script executes (Collaborator-style).
- 🧰 **Payload generator** built into the dashboard (`<script>`, `<img onerror>`,
  `<svg onload>`, attribute-breakout, `javascript:` variants).
- 🔁 **Dual exfil channels** — `fetch` POST with an `<img>`-beacon fallback for
  strict-CSP / no-fetch environments.
- 🔐 **Protected dashboard** — log in with HTTP Basic *or* a shareable secret
  link (`/?key=<your-secret>`); auto-refreshes in the background.
- 💾 **SQLite storage** — survives restarts, zero setup.

---

## Quick start

```bash
# Windows
py server.py

# macOS / Linux
python3 server.py
```

You'll see something like:

```
  Dashboard : http://0.0.0.0:8000/
  Login     : admin / 9fKk2x8QpL3m
  Share link: http://0.0.0.0:8000/?key=9fKk2x8QpL3m
```

Open <http://127.0.0.1:8000/> and log in with the printed credentials.

### Shareable secret link

Instead of the login box you can hand out a single link that carries a secret
key in the query string:

```
http://your-host:8000/?key=SomeLongComplexSecret
```

Anyone with that exact link gets in (the server drops a session cookie so the
dashboard keeps refreshing). Set the key yourself with `--key` / `XSS_KEY`;
if you don't, it defaults to the dashboard password.

> ⚠️ A secret in a URL is convenient but weaker than real auth: it can show up
> in server/proxy logs, browser history and `Referer` headers. Fine for a lab;
> prefer HTTP Basic (or put it behind a reverse proxy with TLS) for anything
> long-lived or internet-exposed. Always use a long, random key.

### Options

```bash
py server.py --port 8000 \
             --public-url https://your-tunnel.example \
             --user admin --password changeme
```

| Flag / env var                 | Meaning                                              |
|---------------------------------|------------------------------------------------------|
| `--host` / `XSS_HOST`           | Bind address (default `0.0.0.0`)                     |
| `--port` / `XSS_PORT`           | Port (default `8000`)                                |
| `--db` / `XSS_DB`               | SQLite file (default `events.db`)                    |
| `--public-url` / `XSS_PUBLIC_URL` | URL victims reach; used in generated payloads      |
| `--user` / `XSS_USER`           | Dashboard username (default `admin`)                 |
| `--password` / `XSS_PASS`       | Dashboard password (random if unset)                 |
| `--key` / `XSS_KEY`             | Secret for `/?key=...` share links (default: password) |

---

## Making it reachable

The victim's browser must be able to reach your server over the network.

**No machine of your own? Host it in the cloud** (no local port-forwarding) —
see [`HOSTING.md`](HOSTING.md) for GitHub Codespaces and one-click deploy from
this repo to Render. The server honors the `$PORT` that cloud hosts inject and
auto-points payloads at the public HTTPS address, so it just works once
deployed.

**Local lab:** the target machine can hit your LAN IP directly, or expose a
local instance through a tunnel:

```bash
# in one terminal
py server.py --port 8000
# in another, e.g. with ngrok / cloudflared
ngrok http 8000
py server.py --public-url https://abcd-1234.ngrok-free.app   # restart with the URL
```

> Note: GitHub itself (a repo or GitHub Pages) can't run this — Pages is static
> and can't receive the callbacks. Use a Python host (Codespaces/Render/etc.).

---

## Using it

1. Open the dashboard, set the **Public base URL** and a **probe name**.
2. Copy a generated payload and inject it into the vulnerable field/parameter.
3. When it executes in a victim's browser, the interaction appears in the
   dashboard within a few seconds.
4. For blind cases, inject the plain OOB ping URL — any hit is logged even if no
   JavaScript runs.

See [`payloads.md`](payloads.md) for a fuller cheat-sheet.

---

## How it works

```
victim page  --executes-->  /c/<probe>.js      (probe script served by you)
                                   |
                                   v
                        collects page data
                                   |  fetch POST  (fallback: <img> GET)
                                   v
your server  --stores-->  events.db  --shows-->  /  (dashboard)
```

The probe never throws on the victim side (everything is wrapped in try/catch),
so a failed channel won't break the host page or tip off the target.

---

## License

MIT — see [`LICENSE`](LICENSE).
