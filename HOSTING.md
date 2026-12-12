# Hosting it publicly (no local port-forwarding)

The victim's browser needs to reach your collaborator over the public internet.
GitHub itself (a normal repo or **GitHub Pages**) **cannot** run this — Pages
only serves static files and can't receive or store the POST callbacks a probe
sends. You need a host that actually runs Python and gives you a public HTTPS
URL. Two options that need no machine of your own, both driven from this repo:

---

## Option A — GitHub Codespaces (runs on GitHub)

1. On the repo page: **Code ▸ Codespaces ▸ Create codespace on main**.
2. In the terminal that opens, run:
   ```bash
   python server.py
   ```
3. Open the **Ports** tab, find port **8000**, right-click it ▸
   **Port Visibility ▸ Public**.
4. Copy the forwarded URL (looks like `https://<name>-8000.app.github.dev`).
   That's your public base URL — paste it into the dashboard payload generator.

Notes: a codespace stops after a period of inactivity (your captured data
survives in `events.db` while it exists; download it before deleting the
codespace). The free tier includes a monthly quota of hours.

---

## Option B — Render.com (always-on URL, deploys from the repo)

1. Sign in at <https://render.com> with your GitHub account.
2. **New + ▸ Blueprint**, pick this repository. Render reads
   [`render.yaml`](render.yaml) and creates a free web service.
3. Before the first deploy, set two environment variables in the Render
   dashboard:
   - `XSS_KEY` — a long random secret for your `/?key=...` share link
   - `XSS_PASS` — a dashboard password
4. Deploy. You get a public URL like `https://xss-collaborator.onrender.com`.
   - Dashboard (share link): `https://xss-collaborator.onrender.com/?key=YOUR_XSS_KEY`
   - Probe for payloads: `https://xss-collaborator.onrender.com/c/NAME.js`

Notes: the free tier spins the service down after ~15 min idle and cold-starts
(~30 s) on the next request — fine for labs, and the first hit after a nap just
takes a moment. The free tier also uses an ephemeral disk, so `events.db` is
reset on redeploy/restart; keep the dashboard open to watch captures live.

Other platforms (Fly.io, Railway, PythonAnywhere, Glitch) work the same way:
they set `$PORT`, which the server already honors; start command `python server.py`.

---

## Important on a public host

- The **dashboard and API are protected** (HTTP Basic *or* the `?key=` link) —
  always set a long `XSS_KEY`/`XSS_PASS` so strangers can't read your captures.
- The **collector endpoints are intentionally open** (`/c/*.js`, `/x`, and the
  OOB catch-all) — they must be, so injected payloads can call back.
- Served payloads auto-point at the host's public HTTPS address (the server
  reads the `Host` / `X-Forwarded-Proto` headers), so you usually don't even
  need `--public-url`.
- Keep using this only against targets you're authorized to test.
