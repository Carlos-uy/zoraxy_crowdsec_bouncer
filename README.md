# Zoraxy CrowdSec Bouncer

> **Thank you to the original creator, AnthonyMichaelTDM!** This plugin grew from your work: you built the first CrowdSec bouncer for Zoraxy and shared it with everyone. Original repository:
> <https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer>
> Without that foundation, none of the improvements below would exist. 🙏

CrowdSec integration for the [Zoraxy](https://zoraxy.aroz.org/) reverse proxy: every request is checked against the bans of your CrowdSec instance and blocked before it reaches your services.

![Zoraxy CrowdSec Bouncer in dark mode](assets/overview-dark.png)

## Highlights

**Safer blocking**

- **Trusted client address.** The address checked against CrowdSec comes from Zoraxy (3.3.5+) or from the direct peer plus forwarding headers *only* when that peer is a trusted proxy. A visitor can no longer hide a banned address by sending `X-Forwarded-For` or `CF-Connecting-IP` themselves. IPv4 addresses written as IPv6 (`::ffff:a.b.c.d`) are matched too.
- **Fail open, never down.** A problem inside the plugin never blocks traffic, and a bad configuration no longer takes the plugin down: the UI shows what to fix.
- **Allowlist** of IPs, CIDR ranges and DDNS host names that are never blocked; private networks are exempt by default.
- **Deny mode** (`block_mode: deny`, Zoraxy 3.3.6+): Zoraxy answers 403 itself, without a round trip to the plugin.

**Everything in the UI**

- Five summary cards: active decisions, **Blocked (active)**, **Blocked count**, processed requests and block rate (see [Summary cards](#summary-cards)).
- Connection status with a **diagnosis** (unreachable, TLS problem, key refused, wrong URL) and CrowdSec answer time.
- **Active decisions** broken down by origin (CAPI, cscli, lists…) and by scenario, and how many are single addresses, ranges or IPv6.
- Recent blocks (IP, host, scenario, origin), top blocked IPs, per-host counters; all of it **persists across restarts**.
- **Check an IP**: shows whether an address is banned, allowlisted or private, and why.
- Full configuration editor applied **without restarting** the plugin; the API key can live in an environment variable instead of the file.
- **Custom block page** with `{{IP}}`, `{{HOST}}`, `{{SCENARIO}}`, `{{TIME}}` and a live preview.
- Modern, theme-aware design (light and dark) that adapts to phones: tables slide sideways instead of squeezing the text.

**CrowdSec options**

- Filter by `origins`, TLS towards the Local API, configurable refresh interval.

See [CHANGELOG.md](CHANGELOG.md) for the details of every release.

## How it works

Since the plugin has to look at all incoming requests, it is a [Dynamic Capture plugin](https://zoraxy.aroz.org/plugins/html/3.%20Basic%20Examples/4.%20Dynamic%20Capture%20Example.html): Zoraxy asks it about each request (`/d_sniff`) and, when the answer is "block", sends the request to the plugin's capture handler (`/d_capture`), which returns the block page.

The bouncer uses CrowdSec's decision stream mode. It keeps the active IP and CIDR bans in memory, requests an initial snapshot at startup and then periodically retrieves only the changes, so there is no Local API lookup per request.

## Screenshots

| Active decisions | Recent blocks |
| --- | --- |
| ![Active decisions](assets/panel-decisions.png) | ![Recent blocks](assets/panel-recent.png) |

| Configuration | Allowlist |
| --- | --- |
| ![Configuration](assets/panel-config.png) | ![Allowlist](assets/panel-allowlist.png) |

| Check an IP | Block page |
| --- | --- |
| ![Check an IP](assets/panel-check.png) | ![Block page](assets/panel-blockpage.png) |

| Light mode | On a phone |
| --- | --- |
| ![Light mode](assets/overview-light.png) | ![Phone layout](assets/mobile-dark.png) |

## Installation

> [!warning]
> These instructions assume Zoraxy running more or less bare metal (for example in an LXC). They are known to be inaccurate when Zoraxy runs in a Docker container, see
> <https://github.com/tobychui/zoraxy/discussions/338#discussioncomment-14613481>.
> The gist is that you need to:
>
> - put your plugins in a directory that you mount to `/opt/zoraxy/plugin/` instead of `/opt/zoraxy/plugins/`
> - run CrowdSec in another container on the **same virtual network** as Zoraxy (so they can talk to each other), and mount your Zoraxy logs into that container so CrowdSec can monitor traffic

General instructions for plugins: <https://zoraxy.aroz.org/plugins/html/1.%20Introduction/3.%20Installing%20Plugin.html>

### From the plugin store (recommended)

In Zoraxy: *Plugins → App Store → Settings → Add Source* and use

```text
https://raw.githubusercontent.com/Carlos-uy/zoraxy_crowdsec_bouncer/refs/heads/main/index.json
```

then *Resync*, install the plugin and open it from the Plugins section.

On first start, the plugin creates a `config.yaml` file if one does not already exist. If `api_key` is still unset, the plugin starts in onboarding mode so the UI remains available while blocking stays disabled.

![Onboarding state in the plugin UI](assets/onboarding.png)

To finish onboarding, open the plugin UI, fill in the CrowdSec LAPI URL and the API key in the **Configuration** section and press *Save and apply*. No restart is needed (editing `config.yaml` and restarting the plugin works too).

> Zoraxy only updates a plugin installed from a store when the binary is named exactly like the plugin's folder
> (`zoraxycrowdsecbouncer`). If you installed it by hand under another name, rename it before using *Update*.

### From GitHub Releases

Create a directory for the plugin if it doesn't exist:

```bash
mkdir -p /opt/zoraxy/plugins/zoraxycrowdsecbouncer
```

Then, copy the link to the latest binary from the [releases page](https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer/releases) and use `wget` to download it to the `zoraxycrowdsecbouncer` directory:

```bash
cd /opt/zoraxy/plugins/zoraxycrowdsecbouncer
# wget <LINK_TO_LATEST_BINARY>
wget https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer/releases/download/v1.3.5/zoraxycrowdsecbouncer_linux_amd64 -O zoraxycrowdsecbouncer
chmod +x zoraxycrowdsecbouncer
```

Do the same for the `config.yaml` file:

```bash
wget https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer/releases/download/v1.3.5/config.yaml
```

### From Source

Clone the repository inside the Zoraxy plugins directory, then build the plugin:

```bash
cd /opt/zoraxy/plugins
git clone https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer.git zoraxycrowdsecbouncer

cd zoraxycrowdsecbouncer
go build
chmod +x zoraxycrowdsecbouncer
```

## Developer tooling

This repo includes a `pre-commit` configuration for Go formatting, vetting, and validating the generated `.introspect` payload.

Install the hook locally with:

```bash
make install-hooks
```

Run the checks manually with:

```bash
pre-commit run --all-files
```

## Post installation

After installing the plugin, and getting to the point where on the zoraxy dashboard you can see it and that it is healthy, you need to do one more thing to actually get it to work:

- add the plugin to a tag, and also add every service you want protected to the same tag.

You'll also need to do some setup with crowdsec, see <https://github.com/tobychui/zoraxy/discussions/338#discussioncomment-12566727>.

## Configuration

Everything below can be edited in the plugin UI. The settings live in `config.yaml` next to the plugin (created with mode `0600`
because it holds the API key). The release also ships a commented sample `config.yaml`.

| Key | Default | Meaning |
| --- | --- | --- |
| `api_key` | – | CrowdSec bouncer key (`sudo cscli bouncers add zoraxy-crowdsec-bouncer`). The environment variable `CROWDSEC_BOUNCER_API_KEY`, when set in Zoraxy's environment, takes precedence and keeps the key out of the file. |
| `agent_url` | `http://127.0.0.1:8080` | CrowdSec Local API. |
| `stream_update_frequency` | `10s` | How often decision changes are pulled. |
| `log_level` | `warning` | `trace`, `debug`, `info`, `warning`, `error`. |
| `is_proxied_behind_cloudflare` | `true` | Believe `CF-Connecting-IP` when the connection comes from Cloudflare's ranges. |
| `ip_source` | `auto` | `auto`: the address Zoraxy resolved, else the direct peer plus headers of trusted proxies. `zoraxy`: only Zoraxy's address. `headers`: ignore Zoraxy's address. |
| `trusted_proxies` | `[]` | IPs/CIDRs of other proxies in front of Zoraxy whose `X-Forwarded-For` / `X-Real-IP` is believed. Ranges broader than /8 (IPv4) or /16 (IPv6) are rejected. |
| `allow_private_ips` | `true` | Never block private, loopback, link-local and CGNAT addresses. |
| `block_mode` | `capture` | `capture`: the plugin answers with the block page. `deny`: Zoraxy answers 403 itself (needs Zoraxy 3.3.6+; on older versions the plugin falls back to `capture` and says so in the UI). |
| `block_page_file` | – | `.html` file in the plugin folder. Empty: `block.html` if it exists, else the built-in page. |
| `origins` | `[]` | Only enforce decisions from these origins (e.g. `crowdsec`, `cscli`, `CAPI`). Empty: all. |
| `lapi_ca_cert_path`, `lapi_cert_path`, `lapi_key_path`, `lapi_insecure_skip_verify` | – | TLS towards the Local API (files are read by the plugin; edit them in `config.yaml`). |

### Which address is checked

- **Zoraxy only (direct exposure):** the TCP peer. Forwarding headers sent by visitors are ignored.
- **Behind Cloudflare:** keep `is_proxied_behind_cloudflare: true`. `CF-Connecting-IP` is honoured only when the connection really
  comes from Cloudflare's published ranges.
- **Behind another proxy (nginx, a load balancer…):** list its address in `trusted_proxies` (or configure Zoraxy's own trusted-proxy
  setting, 3.3.5+), and make sure it overwrites `X-Forwarded-For` instead of passing the visitor's value through.

### Files the plugin creates next to its binary

`config.yaml`, `stats.json` (counters, last 100 blocks, top IPs), `allowlist.json`, and your optional `block.html`.

### Example block page

[`examples/block.html`](examples/block.html) is a ready-to-use custom page: an interactive particle background that reacts to mouse and touch, a small padlock that gets locked with a key, a message explaining that the block lasts as long as the security system decides (and can be permanent), and the details of the request (`{{IP}}`, `{{HOST}}`, `{{SCENARIO}}`, `{{TIME}}`). It is a single self-contained file (about 77 KB, no external requests), so it also works for visitors who are blocked.

![Example block page](assets/blockpage-example.png)

To use it, copy it next to the plugin binary as `block.html` (or point `block_page_file` to it). The embedded logo is the same icon this repository already ships as `icon.png`; swap the `<img>` for your own logo if you prefer.

> CrowdSec and its logo belong to CrowdSec. This project is an independent community plugin and is not affiliated with or endorsed by CrowdSec.

## Web UI

The web UI is available from the Zoraxy web interface in the "Plugins" section. It matches the theme of Zoraxy (dark or light) and checks periodically whether a new version is available, telling you when there is one.

It shows the connection state and its diagnosis, the number of active decisions and when they were last refreshed, counters per host, the last 100 blocked requests (IP, host, scenario, origin), the most blocked IPs, a "Check an IP" box, the allowlist editor, the configuration form and a preview of the block page.

### Summary cards

![Summary cards](assets/cards.png)

| Card | What it shows | Goes down? |
| --- | --- | --- |
| **Active decisions** | Bans currently active in CrowdSec, synchronised every few seconds (`stream_update_frequency`). | Yes, when a ban expires or is removed. |
| **Blocked (active)** | Distinct IPs blocked by Zoraxy through this plugin in the last 24 hours whose ban is still active. | Yes, when you remove a ban or it expires. |
| **Blocked count** | Total requests blocked since the counters started (kept in `stats.json`). | No: it is cumulative. |
| **Processed** | Total requests checked. | No: it is cumulative. |
| **Block rate** | Blocked count divided by processed. | Varies. |

*Blocked (active)* only counts what passes through Zoraxy and this plugin: CrowdSec does not tell bouncers what other components (a firewall bouncer, Cloudflare…) block. It is calculated from the last 100 recent blocks, so on a very busy server an older ban may fall outside that window.

### Onboarding mode

If `api_key` is not set yet, the plugin starts in onboarding mode: the UI stays available, but blocking is disabled until the API key is saved in the Configuration section.

## Local E2E Testing with Docker Compose

This repository includes a [docker-compose.yml](docker-compose.yml) for local end-to-end testing.

The compose stack runs:

- Zoraxy (`zoraxydocker/zoraxy`) with mounted plugin and config directories
- CrowdSec Local API (`crowdsecurity/crowdsec`) for bouncer integration testing
- A simple internal test upstream (`test_webserver`) for proxy route testing

### Quick start (Make tasks)

Use the new dependent Make targets to bootstrap local testing:

```bash
# Onboarding flow (api_key intentionally unset)
make test-env-onboarding

# Fully configured flow (auto-generates CrowdSec API key and writes config)
make test-env-ready
```

Other helpers:

```bash
make test-env-logs
make test-env-down
```

Both `make test-env-onboarding` and `make test-env-ready` also pre-generate the
local Zoraxy config needed for this test stack:

- a proxy rule for `localhost` -> `test_webserver:5678`
- a `protected` plugin group containing `com.anthonyrubick.zoraxycrowdsecbouncer`

### 1. Build the plugin into the mounted plugin directory

```bash
mkdir -p build/plugins/zoraxycrowdsecbouncer
go build -o build/plugins/zoraxycrowdsecbouncer/zoraxycrowdsecbouncer .
chmod +x build/plugins/zoraxycrowdsecbouncer/zoraxycrowdsecbouncer
```

### 2. Start the stack

```bash
docker compose up -d
```

If Docker container picker fails in Zoraxy, set the socket path explicitly before starting compose:

```bash
export DOCKER_SOCKET_PATH="${XDG_RUNTIME_DIR}/docker.sock"
docker compose up -d
```

Open Zoraxy at <http://localhost:8000>.
The container HTTP listener is also exposed at <http://localhost:18080>.
For browser testing through Zoraxy, open <https://localhost:8443>.

### 3. Create a CrowdSec bouncer API key

```bash
docker compose exec crowdsec cscli bouncers add zoraxy-crowdsec-bouncer
```

Copy the generated API key into your plugin config file at:

```text
build/plugins/zoraxycrowdsecbouncer/config.yaml
```

When running in compose, set:

```yaml
agent_url: http://crowdsec:8080
```

### 4. Verify the preloaded Zoraxy config

The local test bootstrap preloads the proxy route and plugin group for you.

In Zoraxy, verify that:

1. the plugin is enabled from the Plugins page.
2. the `protected` plugin group contains the CrowdSec bouncer plugin.
3. the `localhost` host rule exists and is tagged with `protected`.

### 5. Test first-start and onboarding behavior

By default, the plugin creates `config.yaml` on first start if it does not exist and exits.

- If `api_key` is still unset, the plugin enters onboarding mode.
- In onboarding mode, the UI/API still works but blocking is disabled.
- The UI will show an onboarding warning.

You can verify onboarding mode in logs:

```bash
docker compose logs zoraxy | grep -i onboarding
```

### 6. Iterate on code changes

After making local code changes:

```bash
go build -o build/plugins/zoraxycrowdsecbouncer/zoraxycrowdsecbouncer .
docker compose restart zoraxy
```

### 7. Tear down

```bash
docker compose down
```
