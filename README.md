# TrueNAS Client Monitor

A small dashboard app for TrueNAS SCALE (24.10 and later) that shows **which devices use your NAS, how much data each one pulls and sends, and what for**. "What for" means the SMB share and user, NFS export, iSCSI target, installed app (Plex, Jellyfin and so on) or service.

It runs as a single container installed with **Apps → Discover Apps → Install via YAML**. Nothing in it is specific to one NAS.

## What you get

- **Per-client totals:** data pulled from the NAS and sent to it, for the last hour, 24 hours, 7 days or 30 days, kept in a local SQLite database.
- **Purpose:** traffic is labelled with your installed apps' published ports (read from the TrueNAS API) and well-known services (SMB, NFS, iSCSI, SSH, rsync, the web UI and others).
- **Share and session context from the TrueNAS API:** SMB share, dataset path and user; NFS exports; iSCSI targets.
- **Outbound view:** what the NAS itself connects to, such as cloud sync, updates and replication.
- **Device names:** from reverse DNS, MAC addresses from the neighbour table, and names you set in the UI.
- Light and dark themes, and keyboard-accessible charts with a table view.

## How it works

| Source | Gives | Needs |
|---|---|---|
| Kernel connection tracking (`conntrack`) | Bytes per client for every protocol, including traffic to apps | `net.netfilter.nf_conntrack_acct = 1` |
| `ss` socket counters (automatic fallback) | Bytes per client for TCP connections to the NAS itself | nothing |
| TrueNAS API (`smb.status`, `nfs.get_nfs*_clients`, `iscsi.global.sessions`, `app.query`, `sharing.smb.query`) | Shares, users, exports, targets, app ports | a read-only API key |

The collector polls every 10 seconds and stores per-minute totals. It does not capture packets and never reads file contents.

## Install on TrueNAS

1. **Turn on connection accounting** (recommended, for full coverage). Go to System → Advanced Settings → Sysctl → Add:
   - Variable: `net.netfilter.nf_conntrack_acct`
   - Value: `1`
   - Description: any label you'll recognize later, for example:
     - `Enable per-connection byte/packet counters for TrueNAS Client Monitor`
     - `Per-connection traffic counters for TrueNAS Client Monitor (set 0 or delete to disable)`
   - Enabled: checked

   Without it the app still works, but it counts only TCP traffic to the NAS itself and misses app traffic.

   > **What this setting costs.** It adds packet and byte counters to connections the kernel already tracks. Docker turns connection tracking on as soon as Apps are in use.
   > - **Overhead:** about 32 bytes of memory per open connection and one counter update per packet. That's negligible at home or small-office traffic levels. It might be measurable on 10–25 GbE links at very high packet rates.
   > - **Applies to new connections only:** connections already open when you turn it on stay uncounted until they reconnect. Restart the SMB service, or reboot, to start from a clean slate.
   > - **No behavior change:** firewall rules and routing are untouched. Nothing is logged to disk, and no packet contents are captured. The counters live in memory and vanish when a connection closes.
   > - **Reversible:** delete the Sysctl entry or set it to `0`, then reboot.
   > - **Boot warning without Apps:** if Apps were never set up, connection tracking may not be loaded and TrueNAS can show a harmless error applying the setting at boot.
2. **Create an API key.** Click the user icon (top right) → My API Keys (or Credentials → Users → API Keys) → Add. A key for a user with read-only admin access is enough.
3. **Install the app.** Go to Apps → Discover Apps → ⋮ → Install via YAML, then paste [`compose.yaml`](compose.yaml) and set:
   - `TRUENAS_API_KEY`: the key from step 2
   - `DASHBOARD_PASSWORD`: the password for the dashboard (username `admin` by default)
4. Open `http://<your-nas-ip>:8095`.

The container uses **host networking** and the **NET_ADMIN** capability. It needs both to see the NAS's own connections and to read the kernel's connection table. Data is kept in the `monitor-data` volume. To keep it on a dataset instead, replace that volume with a host path such as `/mnt/<pool>/apps/client-monitor:/data`.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `TRUENAS_URL` | `wss://127.0.0.1/api/current` | TrueNAS API. On 24.10 the app falls back to `/websocket` automatically |
| `TRUENAS_API_KEY` | — | API key. Without it, share, user and app labels are off |
| `TRUENAS_VERIFY_TLS` | `false` | Verify the NAS certificate (self-signed by default) |
| `DASHBOARD_USER` / `DASHBOARD_PASSWORD` | `admin` / — | Basic auth for the dashboard. No password means no login |
| `PORT` | `8095` | Dashboard port |
| `COLLECTOR` | `auto` | `auto`, `conntrack` or `ss` |
| `POLL_INTERVAL` | `10` | Seconds between traffic samples |
| `CONTEXT_INTERVAL` | `30` | Seconds between TrueNAS API refreshes |
| `RETENTION_DAYS` | `30` | History kept |
| `DEMO` | `false` | Fill the dashboard with simulated data, clearly marked as such |

## Security

**Connection accounting (`nf_conntrack_acct`) has almost no security impact:**
- Only root or processes with `NET_ADMIN` on the NAS can read the counters. Those can already see every connection's addresses and ports.
- It opens no ports, loads no new code and changes no firewall rules.
- The connection-tracking table keeps its existing size cap, so it doesn't make floods worse.
- Only byte and packet counts are kept, in memory. Data contents are never recorded.

**What deserves attention is the app itself:**
- **Host networking and `NET_ADMIN`:** the container can see, and in principle change, the NAS's network settings. The app only reads. Pin a version tag (for example `:1.0.0`) instead of `:latest` so updates are a deliberate choice.
- **The TrueNAS API key:** create it for a user with **read-only admin** access, not full admin. The app only calls read methods.
- **The dashboard reveals usage patterns:** which devices and users touch which shares, and when. Set `DASHBOARD_PASSWORD`, and keep port 8095 on your LAN or VPN. Never forward it to the internet.
- **No built-in HTTPS:** the dashboard password is sent with basic auth over plain HTTP. If that matters on your network, put it behind a reverse proxy with TLS.

## Limitations

- Bytes are counted per connection, so a client behind NAT or a VPN shows up as its gateway's address.
- Share context comes from live sessions sampled every 30 seconds. A device is linked to the shares it had open, but bytes are not split per share.
- Services on non-standard ports appear as `TCP <port>` unless they belong to an installed app.
- In `ss` fallback mode, traffic to apps running in bridge-networked containers is not visible.

## Development

```bash
python -m venv .venv
.venv/bin/pip install -r requirements-dev.txt     # Windows: .venv\Scripts\pip
.venv/bin/pytest -q
DEMO=true DB_PATH=./data/demo.db .venv/bin/uvicorn app.main:app --port 8095
```

Pushing to `main` (or a `v*` tag) on GitHub runs the tests and publishes a multi-arch image to `ghcr.io/<owner>/<repo>` via [`.github/workflows/image.yml`](.github/workflows/image.yml).
