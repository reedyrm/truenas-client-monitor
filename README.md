# TrueNAS Client Monitor

[![Build image](https://github.com/reedyrm/truenas-client-monitor/actions/workflows/image.yml/badge.svg)](https://github.com/reedyrm/truenas-client-monitor/actions/workflows/image.yml)
[![CodeQL](https://github.com/reedyrm/truenas-client-monitor/actions/workflows/codeql.yml/badge.svg)](https://github.com/reedyrm/truenas-client-monitor/actions/workflows/codeql.yml)
[![Security scan](https://github.com/reedyrm/truenas-client-monitor/actions/workflows/security.yml/badge.svg)](https://github.com/reedyrm/truenas-client-monitor/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/reedyrm/truenas-client-monitor/badge)](https://scorecard.dev/viewer/?uri=github.com/reedyrm/truenas-client-monitor)

A small dashboard app for TrueNAS SCALE (24.10 and later) that shows **which devices use your NAS, how much data each one pulls and sends, and what for**. "What for" means the SMB share and user, NFS export, iSCSI target, installed app (Plex, Jellyfin and so on) or service.

It runs as a single container installed with **Apps → Discover Apps → Install via YAML**. Nothing in it is specific to one NAS.

## What you get

- **Per-client totals:** data pulled from the NAS and sent to it, for the last hour, 24 hours, 7 days or 30 days, kept in a local SQLite database.
- **Purpose:** traffic is labelled with your installed apps' published ports (read from the TrueNAS API) and well-known services (SMB, NFS, iSCSI, SSH, rsync, the web UI and others).
- **Share and session context from the TrueNAS API:** SMB share, dataset path and user; NFS exports; iSCSI targets.
- **Per-dataset data:** how much was read from and written to each ZFS dataset, with an estimate of which clients it came from.
- **Outbound view:** what the NAS and its apps connect to, such as cloud sync, updates and replication. Connections an app makes itself are named after the app (for example "App: qbittorrent"), so you can see which app is downloading or uploading, and to where.
- **Device names:** from reverse DNS, MAC addresses from the neighbour table, and names you set in the UI.
- **Device maker, company and country:** the maker behind each MAC address (for example "Raspberry Pi Foundation"), and the company and country behind public IP addresses (for example "Google LLC · United States"). See [Where maker, company and country come from](#where-maker-company-and-country-come-from).
- **Clients from the internet:** clients connecting from outside your network get an **Internet** tag, and an **Exposed to the internet** card lists the services they reach and where they connect from. See [Clients from the internet](#clients-from-the-internet).
- **Diagnostics page:** checks every data source on your NAS and says how to fix what isn't working.
- Light and dark themes, and keyboard-accessible charts with a table view.

## How it works

| Source | Gives | Needs |
|---|---|---|
| Kernel connection tracking (`conntrack`) | Bytes per client for every protocol, including traffic to apps | `net.netfilter.nf_conntrack_acct = 1` |
| `ss` socket counters (automatic fallback) | Bytes per client for TCP connections to the NAS itself | nothing |
| TrueNAS API (`smb.status` or the SMB `audit.query` log, `nfs.get_nfs*_clients`, `iscsi.global.sessions`, `app.query`, `sharing.smb.query`, `sharing.nfs.query`) | Shares, users, exports, targets, app ports | a read-only API key |
| ZFS kstats (`/proc/spl/kstat/zfs/<pool>/objset-*`) | Bytes read and written per dataset | nothing (visible to containers on TrueNAS SCALE) |
| IEEE registry and DB-IP Lite (downloaded monthly) | Device maker, company and country | internet access from the NAS, or `LOOKUPS=false` |

The collector polls every 10 seconds and stores per-minute totals. It does not capture packets and never reads file contents.

**How apps are identified.** TrueNAS runs each app in its own container network. The app reads each app's network from the TrueNAS API (`app.query`), and the kernel's connection table shows which container address a connection came from or was forwarded to. Together they name the app, both for traffic to its ports and for connections it makes itself. The Diagnostics page lists the apps it identified.

**How dataset data is linked to clients.** ZFS counts bytes per dataset but not who asked for them. Every poll, the app splits each dataset's reads among the clients that had an SMB or NFS session open on it, in proportion to the data each pulled over SMB/NFS in those 10 seconds. Writes are split by the data each sent. A client is never credited with more than it moved over the network. What's left (apps such as Plex reading media, local jobs, replication) shows as "Apps, local jobs or unknown". These are estimates: they're accurate when one client uses a share at a time, and approximate when several do.

## Install on TrueNAS

1. **Turn on connection accounting** (recommended, for full coverage). Go to System → Advanced Settings → Sysctl → Add:
   - Variable: `net.netfilter.nf_conntrack_acct`
   - Value: `1`
   - Description: `Enables per-connection byte/packet counters for TrueNAS Client Monitor (set 0 or delete to disable)`
   - Enabled: checked

   Without it the app still works, but it counts only TCP traffic to the NAS itself and misses app traffic.

   > **What this setting costs.** It adds packet and byte counters to connections the kernel already tracks. Docker turns connection tracking on as soon as Apps are in use.
   > - **Overhead:** about 32 bytes of memory per open connection and one counter update per packet. That's negligible at home or small-office traffic levels. It might be measurable on 10–25 GbE links at very high packet rates.
   > - **Applies to new connections only:** connections already open when you turn it on stay uncounted until they reconnect. Restart the SMB service, or reboot, to start from a clean slate.
   > - **No behavior change:** firewall rules and routing are untouched. Nothing is logged to disk, and no packet contents are captured. The counters live in memory and vanish when a connection closes.
   > - **Reversible:** delete the Sysctl entry or set it to `0`, then reboot.
   > - **Boot warning without Apps:** if Apps were never set up, connection tracking may not be loaded and TrueNAS can show a harmless error applying the setting at boot.
2. **Create an API key** for a read-only user. See [Create a read-only API user](#create-a-read-only-api-user) below. Don't use a full admin's key: the app only reads, so read-only admin access is enough.
3. **Install the app.** Go to Apps → Discover Apps → ⋮ → Install via YAML, then paste [`compose.yaml`](compose.yaml) and set:
   - `TRUENAS_API_KEY`: the key from step 2
   - `DASHBOARD_PASSWORD`: the password for the dashboard (username `admin` by default)

   Two settings make outside connections, and both are on (`"true"`) by default:
   - `LOOKUPS`: downloads the free device-maker and IP-location databases once a month, for the maker, company and country columns. The lookups themselves happen on the NAS.
   - `REVERSE_DNS`: looks up device and host names through the NAS's DNS servers.

   To keep everything on your network, set both to `"false"`. The app then makes no outside requests at all; see [Privacy](#privacy-your-data-stays-on-the-nas) for what each one sends and what you give up.
4. Open `http://<your-nas-ip>:8095`, then open **Diagnostics** (top right) to check that everything works.

The container uses **host networking** and the **NET_ADMIN** capability. It needs both to see the NAS's own connections and to read the kernel's connection table. Data is kept in the `monitor-data` volume. To keep it on a dataset instead, replace that volume with a host path such as `/mnt/<pool>/apps/client-monitor:/data`.

## Troubleshooting

Open **Diagnostics** from the dashboard (or `http://<your-nas-ip>:8095/diagnostics`). It checks each data source and shows what's wrong and how to fix it:

- connection accounting, the command-line tools, the traffic collector and the NAS's own addresses
- the TrueNAS API connection, and each API method the app uses, with a sample of what it returned (secret-looking fields are hidden)
- the ZFS dataset counters
- the maker, company and country databases
- the database, and recent warnings and errors

To report a problem, select **Copy report for an issue** and paste it into a [GitHub issue](https://github.com/reedyrm/truenas-client-monitor/issues). The copied report replaces IP and MAC addresses, user names and the NAS name with placeholders. Read it before you post it.

## Where maker, company and country come from

All three come from free databases that the app downloads into its data volume and refreshes every month. **Lookups happen on the NAS: no device or IP address is ever sent to an outside service.** The only outside connections are the monthly downloads, which reveal your NAS's public IP to the two download sites, as any download does.

| Shows | Source | Notes |
|---|---|---|
| Device maker | [IEEE MAC address registry](https://standards.ieee.org/products-programs/regauth/) (public) | The first half of a MAC address identifies the company that made the network chip. Phones and laptops often use a **private (randomized) MAC address** on Wi-Fi, which hides the maker; the app labels those as such. Only devices on the same network as the NAS have a MAC address it can see. |
| Company | [DB-IP Lite](https://db-ip.com/db/lite.php) ASN database, CC BY 4.0 | The organization that owns the IP range, such as a cloud provider, ISP or CDN. For cloud-hosted services this is often the host (for example "Amazon.com, Inc.") rather than the brand you use. |
| Country | [DB-IP Lite](https://db-ip.com/db/lite.php) country database, CC BY 4.0 | Where the IP range is registered or routed, accurate to the country level in most cases. VPNs and CDNs report their own locations. |

Local addresses (192.168.x.x, 10.x.x.x and so on) have no company or country, so the dashboard shows the device maker for them instead.

To turn the downloads off, set `LOOKUPS=false`. You can still copy the files into the `reference` folder of the data volume yourself: `oui-MA-L.csv`, `oui-MA-M.csv` and `oui-MA-S.csv` from the IEEE, and `dbip-country.mmdb` and `dbip-asn.mmdb` (unzipped) from DB-IP.

## App icon (optional)

Apps installed with **Install via YAML** show a generic icon in the TrueNAS Apps list, and the compose file has no field to change it. The app ships its own icon, [`app/static/icon.svg`](app/static/icon.svg), which the dashboard also uses as its favicon. Setting it in TrueNAS is an **unofficial tweak**: it edits TrueNAS's internal app metadata, and the change may be reverted when the app is updated or redeployed.

1. Open a shell on the NAS (System → Shell, or SSH) and edit the app's metadata file. The app name is the one shown in the Apps list:

   ```bash
   sudo cp /mnt/.ix-apps/app_configs/truenas-client-monitor/metadata.yaml ~/metadata.yaml.bak
   sudo nano /mnt/.ix-apps/app_configs/truenas-client-monitor/metadata.yaml
   ```

2. Inside the `metadata:` section, set the `icon:` line (add it if it's missing) to:

   ```yaml
     icon: https://cdn.jsdelivr.net/gh/reedyrm/truenas-client-monitor@main/app/static/icon.svg
   ```

   Use the jsDelivr link, not a `raw.githubusercontent.com` link. GitHub serves raw SVGs as plain text, so browsers won't show them as images. Don't point it at the dashboard on port 8095 either. That URL is behind the dashboard password, and over plain HTTP the TrueNAS UI (on HTTPS) will block it.

3. Reload the Apps page.

If the icon doesn't change, some TrueNAS versions read the icon from the shared file `/mnt/.ix-apps/metadata.yaml`, under the app's entry. Make the same edit there. To undo the change, restore the backup.

## Create a read-only API user

TrueNAS SCALE 24.04 and later include a **Read-Only Administrator** role (`READONLY_ADMIN`). A user with this role can view all settings, shares and sessions but can't change anything. They also can't see secrets such as passwords or keys. That's everything the app needs. TrueNAS 25.10 has one gap, which the app works around.

> **TrueNAS 25.10: SMB details come from the audit log.** In 25.10, TrueNAS made `smb.status` an internal method that only a full admin can call, so Diagnostics shows it as "Not authorized (EACCES)". With `AUDIT_LOG` on, which is the default, the app reads SMB sign-ins from the TrueNAS audit log instead. Read-Only Admin can read that log.
>
> - **User names:** TrueNAS always logs SMB sign-ins, so each SMB client's user name still appears.
> - **Shares:** TrueNAS logs which share a client opens only for shares with audit logging on. To turn it on, edit the share, open **Advanced Options** and tick **Audit Logging**. Without it, SMB clients show "(signed in, share not in audit log)", and their dataset reads and writes go under **Not attributed** instead of under each client.
> - **Not affected:** NFS and iSCSI.
>
> A full-admin API key would avoid the gap, but it lets the app change anything on the NAS, so keeping the read-only key is the safer choice. Earlier versions let Read-Only Admin read SMB sessions, and TrueNAS's development code allows it again.

**1. Create the user.** Go to Credentials → Users → Add.

- Username: something recognizable, such as `client-monitor`
- Full Name: `TrueNAS Client Monitor`
- Password: set a strong one, or tick **Disable Password** if your version offers it. The app signs in with the API key only.
- Give the user read-only admin access. How you do this depends on your version:
  - **25.10 and later:** under **Access**, turn on **TrueNAS Access** and set the role to **Read-Only Admin**. Leave SMB, SSH and Shell access off.
  - **24.10 and 25.04:** in **Auxiliary Groups**, add **`truenas_readonly_administrators`**. Don't add `builtin_administrators`, because that group gives full admin. Leave the shell set to `nologin` and SSH off.
- Save.

**2. Create an API key for that user.** Go to Credentials → Users → API Keys (on some versions, the user icon at top right → My API Keys) → Add.

- Name: `client-monitor`
- Username: the user you just created. If your version doesn't let you choose the user, sign in to the web UI as that user and create the key under **My API Keys**.
- Expiration: optional. If you set one, renew the key before it expires, or the share and app labels will stop updating.
- Save. **Copy the key now**, because TrueNAS shows it only once. Use it as `TRUENAS_API_KEY`.

**3. Check the access** (optional). Go to Credentials → Groups → Privileges (or Credentials → Privileges) and open **Read-Only Administrator** to see the roles it grants. For narrower access, you can instead create a custom privilege with only the `*_READ` roles for sharing (SMB, NFS, iSCSI), apps and system info. Map it to a local group and put the user in that group. If share or app labels go missing afterwards, the privilege is missing a role. Check the app's logs for permission errors.

To revoke access later, delete the API key, or disable the user.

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
| `LOOKUPS` | `true` | Download the device-maker and IP-location databases monthly |
| `REVERSE_DNS` | `true` | Look up device and host names through the NAS's DNS servers. `false` turns these lookups off; name devices in the dashboard instead |
| `AUDIT_LOG` | `true` | When TrueNAS refuses `smb.status` (25.10 with a read-only key), read SMB user names and shares from the TrueNAS audit log instead. Read on the NAS; nothing leaves it |
| `ZFS_KSTAT_DIR` | `/proc/spl/kstat/zfs` | Where the ZFS dataset counters are read from |
| `DEMO` | `false` | Fill the dashboard with simulated data, clearly marked as such |

## Privacy: your data stays on the NAS

Everything the app collects is processed and stored inside the container, in its `monitor-data` volume on your NAS. There's no cloud service, account, telemetry, analytics or "phone home". The web framework's optional OpenTelemetry support is switched off in the code, so no environment variable can turn on exporting. The app never uploads traffic records, device names, share names, user names or any other data it collects.

**What it reads, all on the NAS itself:**
- the kernel's connection table and socket counters (byte counts per connection, never packet contents)
- the TrueNAS API, to read sessions, shares and app ports. With the default `TRUENAS_URL` (`wss://127.0.0.1/api/current`) this connection never leaves the NAS. If you point `TRUENAS_URL` at another address, the app's API key and API replies travel to it.
- ZFS dataset counters, the neighbour (ARP) table and the NAS's own network addresses

**What the dashboard sends:** pages and data go only to the browsers that open the dashboard, behind `DASHBOARD_PASSWORD` if you set one. The page loads no outside scripts, fonts or images.

**The only network requests the app makes itself:**

| Request | Goes to | What it reveals | How to turn it off |
|---|---|---|---|
| Monthly download of the maker list and the IP-location databases | `standards-oui.ieee.org` and `download.db-ip.com` | Your NAS's public IP, and that it runs this app (the request names the app's GitHub page as its user agent). Nothing the app collected is sent: the request is a plain file download. | `LOOKUPS=false` |
| Reverse DNS (turns IP addresses into names) for every address seen, once a day each | The DNS servers set in TrueNAS (Network → Global Configuration). The container uses the NAS's own DNS settings. | The IP addresses being looked up. Whether these leave your network depends on your DNS setup (see below). | `REVERSE_DNS=false` |

**Where reverse DNS lookups end up:**
- **Remote hosts** (the outbound view, and any client connecting from the internet): the lookup goes to the internet unless your DNS server has the answer cached. It reaches your DNS provider and the network that owns the address. This is the same lookup any tool showing host names makes.
- **Devices on your network with private IPv4 addresses** (192.168.x.x, 10.x.x.x, 172.16–31.x.x): if TrueNAS uses your router for DNS, most routers answer these locally and don't forward them. If TrueNAS uses a public DNS server directly (for example 1.1.1.1 or 8.8.8.8), these lookups go to that provider, which can't answer them but does receive them.
- **Devices on your network with public IPv6 addresses:** these addresses belong to your ISP's range, so the lookup is normally forwarded to the internet like a remote host's.

Both are on by default, because names, makers and countries make the dashboard far easier to read.

**To keep everything on your network,** set both to `false`:

```yaml
      LOOKUPS: "false"
      REVERSE_DNS: "false"
```

The app then makes no outside requests at all: no downloads and no DNS lookups. Devices show by IP and MAC address until you name them in the dashboard. Maker, company and country stay blank unless you copy the database files in yourself (see [Where maker, company and country come from](#where-maker-company-and-country-come-from)). The Diagnostics page shows both settings as "Off".

With only `LOOKUPS=false`, nothing the app collected leaves your network except reverse DNS lookups, which are IP addresses only.

You can check this yourself: the code is short and open, and the [Diagnostics](#troubleshooting) page lists every data source the app uses.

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

## Clients from the internet

Most clients sit on your own network. A client that connects from the internet usually means a port is forwarded to the NAS, on purpose (for example for Plex) or not (for example through UPnP). The dashboard tags such clients **Internet**. When there are any in the selected range, it shows an **Exposed to the internet** card listing each service they reached, how many clients used it, how much data it moved, and the countries and companies they connected from. Diagnostics shows the same for the last 24 hours.

A client counts as "from the internet" when all three are true:
- its address is public, so not a private (192.168.x.x, 10.x.x.x and so on), CGNAT (100.64.x.x) or link-local address
- its address isn't inside a subnet configured on one of the NAS's own network interfaces. LAN devices often have public IPv6 addresses, and this keeps them from being flagged.
- the NAS hasn't seen a MAC address for it. A MAC address means the device is on the same local network.

Limits:
- Traffic that comes in through a reverse proxy, a VPN or a tunnel (for example Tailscale or Cloudflare Tunnel) shows the proxy's or VPN's address instead. Clients on a VPN that gives them private addresses count as local.
- Exposure only shows up when someone actually connects. A forwarded port nobody uses doesn't appear, so check your router for the full list.
- Behind CGNAT, connections from the internet usually can't reach the NAS directly, so this card mostly stays empty.

## Limitations

- Bytes are counted per connection, so a client behind NAT or a VPN shows up as its gateway's address.
- Share context comes from live sessions sampled every 30 seconds. Per-dataset bytes are exact, but which client caused them is an estimate (see [How it works](#how-it-works)). iSCSI traffic isn't linked to datasets.
- Dataset counters count reads served from cache too, so a dataset can show more reads than the disks did. Scrubs and resilvers aren't counted.
- Services on non-standard ports appear as `TCP <port>` unless they belong to an installed app.
- In `ss` fallback mode, traffic to apps running in bridge-networked containers is not visible.
- Apps are identified by their container network, which only works for apps with their own network (the TrueNAS default). Apps set to use host networking share the NAS's address, so their own connections show as the NAS.
- Apps on other servers that use the NAS (for example over NFS) show as that server. The NAS can't see which app on the server made a request; giving each app its own dataset makes the Datasets view show it.

## Development

```bash
python -m venv .venv
.venv/bin/pip install -r requirements-dev.txt     # Windows: .venv\Scripts\pip
.venv/bin/pytest -q
DEMO=true DB_PATH=./data/demo.db .venv/bin/uvicorn app.main:app --port 8095
```

Pushing to `main` (or a `v*` tag) on GitHub runs the tests and publishes a multi-arch image to `ghcr.io/<owner>/<repo>` via [`.github/workflows/image.yml`](.github/workflows/image.yml).

## License

[MIT](LICENSE). Use, modify, fork and share it freely. It comes as is, with no warranty, and the author is not liable for anything that results from using it.

The app downloads, but doesn't include, third-party data: [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) and the IEEE public MAC address registry.
