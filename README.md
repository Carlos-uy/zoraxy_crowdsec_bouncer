# zoraxy-crowdsec-bouncer

CrowdSec integration for the Zoraxy reverse proxy. This is a fork of
[AnthonyMichaelTDM/zoraxy_crowdsec_bouncer](https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer)
that keeps the same plugin ID, so tags and plugin groups already assigned in Zoraxy keep working.

What this fork adds (see [CHANGELOG.md](CHANGELOG.md)):

- **Trusted client address.** The address that is checked against CrowdSec comes from Zoraxy (3.3.5+) or from a direct peer
  plus forwarding headers *only* when that peer is a trusted proxy. A visitor can no longer hide a banned address by sending
  `X-Forwarded-For` or `CF-Connecting-IP` themselves. IPv4 addresses written as IPv6 (`::ffff:a.b.c.d`) are matched too.
- **Allowlist** (UI): IPs, CIDR ranges and DDNS host names that are never blocked; private networks are exempt by default.
- **Everything in the UI**: connection status, last decisions update, recent blocks (with scenario), top IPs, "Check an IP",
  and the whole configuration, applied without restarting the plugin. Counters survive restarts (`stats.json`).
- **Customizable block page** with `{{IP}}`, `{{HOST}}`, `{{SCENARIO}}`, `{{TIME}}`, or `block_mode: deny` (Zoraxy 3.3.6+).
- **CrowdSec options**: filter by `origins`, TLS towards the Local API, API key from an environment variable.
- A plugin problem never blocks traffic (fail open) and never takes the plugin down (no more fatal exits on bad config).

References:

- [Zoraxy Plugin Documentation](https://zoraxy.aroz.org/plugins/html/)
- [Crowdsec Documentation](https://docs.crowdsec.net/)
- [go-cs-bouncer](https://github.com/crowdsecurity/go-cs-bouncer)

See [CHANGELOG.md](CHANGELOG.md) for release notes.

Since this needs to look at all incoming requests, it is implemented as a [Dynamic Capture Plugin](https://zoraxy.aroz.org/plugins/html/3.%20Basic%20Examples/4.%20Dynamic%20Capture%20Example.html).

The bouncer uses CrowdSec's decision stream mode. It keeps active IP and CIDR ban decisions in memory, requests an initial snapshot at startup, and then periodically retrieves only decision deltas from CrowdSec. This avoids a Local API lookup for every proxied request.

## Installation

> [!warning]
> These instructions are assuming you have a similar setup to me, that is, are running zoraxy more-or-less bare metal (I'm using an LXC, but the idea is the same).
>
> They are known to be inaccurate if you run Zoraxy in a docker container, see the following
>
> - <https://github.com/tobychui/zoraxy/discussions/338#discussioncomment-14613481>
>
> The gist seems to be that you need to:
>
> - put your plugins in a directory that you mount to `/opt/zoraxy/plugin/` instead of `/opt/zoraxy/plugins/`
> - run crowdsec in another container on the **same virtual network** as Zoraxy (so they can talk to eachother), and make sure you mount your zoraxy logs to this container so crowdsec can monitor traffic

<https://zoraxy.aroz.org/plugins/html/1.%20Introduction/3.%20Installing%20Plugin.html>

### From the Official Plugin Store

Install the plugin from the Zoraxy plugin store, then open it from the Plugins section in the Zoraxy UI.

On first start, the plugin creates a `config.yaml` file if one does not already exist. If `api_key` is still unset, the plugin starts in onboarding mode so the UI remains available while blocking stays disabled.

![Onboarding state in the Zoraxy Crowdsec Bouncer plugin UI](assets/WebUI-Onboarding.png)

To finish onboarding, open the plugin UI, fill in the CrowdSec LAPI URL and the API key in the **Configuration** section and
press *Save and apply*. No restart is needed (editing `config.yaml` and restarting the plugin works too).

> Zoraxy only updates a plugin installed from a store when the binary is named exactly like the plugin's folder
> (`zoraxycrowdsecbouncer`). If you installed it by hand under another name, rename it before using *Update*.

### From a custom plugin store (this fork)

In Zoraxy: *Plugins → App Store → Settings → Add Source* and use
`https://raw.githubusercontent.com/Carlos-uy/zoraxy_crowdsec_bouncer/refs/heads/main/index.json`, then Resync.

### From GitHub Releases

Create a directory for the plugin if it doesn't exist:

```bash
mkdir -p /opt/zoraxy/plugins/zoraxycrowdsecbouncer
```

Then, copy the link to the latest binary from the [releases page](https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer/releases) and use `wget` to download it to the `zoraxycrowdsecbouncer` directory:

```bash
cd /opt/zoraxy/plugins/zoraxycrowdsecbouncer
# wget <LINK_TO_LATEST_BINARY>
wget https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer/releases/download/v1.3.2/zoraxycrowdsecbouncer_linux_amd64 -O zoraxycrowdsecbouncer
chmod +x zoraxycrowdsecbouncer
```

Do the same for the `config.yaml` file:

```bash
wget https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer/releases/download/v1.3.2/config.yaml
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

## Web UI

The web UI is available from the Zoraxy web interface in the "Plugins" section.

The UI shows the connection state, the number of active decisions and when they were last refreshed, counters per host,
the last 100 blocked requests (IP, host, scenario, origin), the most blocked IPs, a "Check an IP" box, the allowlist editor,
the configuration form and a preview of the block page.

### Onboarding Mode

If `api_key` is not set yet, the plugin starts in onboarding mode. In this state,
the UI remains available, but blocking stays disabled until the API key is saved in the Configuration section.

![Onboarding warning shown in the Crowdsec Bouncer plugin UI](assets/WebUI-Onboarding.png)

Additionally, the web UI will periodically check for updates and will tell you when an update is available.

![Update available banner in the Crowdsec Bouncer plugin UI](assets/WebUI-Update-Available.png)

The web UI will match the theme of the Zoraxy web interface, if you have it in dark mode, the web UI will also be in dark mode.

### Dark Mode

![Crowdsec Bouncer plugin UI in dark mode](assets/WebUI-Dark.png)

### Light Mode

![Crowdsec Bouncer plugin UI in light mode](assets/WebUI-Light.png)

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
