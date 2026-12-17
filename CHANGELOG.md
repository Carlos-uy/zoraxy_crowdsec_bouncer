# Changelog

## v1.3.4 (fork Carlos-uy)

* UI: the two block page buttons no longer touch each other when they wrap onto two lines on a phone (they sit in a row with a gap).

## v1.3.3 (fork Carlos-uy)

* UI on narrow screens (phones): tables keep a readable minimum width and their box scrolls sideways, instead of squeezing every column until the text broke letter by letter; two-column areas stack, the cards go two per row, and the empty-table messages stay visible.
* UI: singular wording in the decisions summary ("1 range", "1 ban", "1 single address").

## v1.3.2 (fork Carlos-uy)

* UI: "Active decisions" panel with the bans broken down by origin (CAPI, cscli, lists…) and by scenario, and how many are single addresses, ranges or IPv6.
* Connection diagnosis: every 30 s (and right after saving the configuration) the plugin asks the Local API whether it is reachable and accepts the API key, and the UI explains the failure (unreachable, TLS problem, key refused, wrong URL) instead of only "no recent answer".

## v1.3.1 (fork Carlos-uy)

* UI: redesigned with theme-aware cards and panels (readable in Zoraxy's light and dark mode), a connection pill in the header, and tables whose long values (hosts, scenarios, IPs) wrap instead of being cut at the edges.

## v1.3.0 (fork Carlos-uy)

Security

* The client address now comes from Zoraxy's resolved `client_ip` (Zoraxy 3.3.5+) or from forwarding headers sent by a *trusted* proxy only. Before, `X-Forwarded-For` / `CF-Connecting-IP` written by the visitor decided which address was checked, so a banned visitor could evade the ban. New settings `ip_source` and `trusted_proxies`.
* IPv4 addresses presented as IPv6 (`::ffff:a.b.c.d`) now match IPv4 decisions.
* `config.yaml` is written with mode `0600`, and the API key can come from `CROWDSEC_BOUNCER_API_KEY`.
* The unauthenticated `/api/headers` endpoint was removed.

Reliability

* A decision without origin no longer panics the sniff handler (a panic meant the request was let through).
* The sniff handler recovers from unexpected errors and lets the request through instead of failing.
* Metrics no longer take an exclusive lock per request, host labels are capped (a client-chosen `Host` could grow memory without limit), and a key collision between origin and host was fixed.
* The block page sets its headers before the status code (they were silently dropped), plus `no-store` and `nosniff`.
* The update check was rewritten: it follows this fork's releases, has a timeout, no data races and a working rate limit.
* A bad or incomplete configuration no longer stops the plugin (`Fatalf` removed); the UI shows the problem.

Features

* Allowlist of IPs, CIDR ranges and DDNS host names; private networks are never blocked unless `allow_private_ips: false`.
* UI: connection status, last decisions update, recent blocks with scenario, top IPs, per-host counters, "Check an IP", full configuration editor applied without restart. Counters persist in `stats.json`.
* Block page with `{{IP}}`, `{{HOST}}`, `{{SCENARIO}}`, `{{TIME}}` (`block.html` or `block_page_file`); `block_mode: deny` for Zoraxy 3.3.6+.
* `origins` filter and TLS options for the CrowdSec Local API.
* Custom plugin store files (`index.json`, `.introspect`, `.releaseurl`) and releases that are no longer marked pre-release, so `releases/latest` works.

Maintenance

* CI runs tests with `-race`, `govulncheck` and a pinned `staticcheck`; releases check the tag against the plugin version.
* `docker-compose.yml` takes the Zoraxy version from `ZORAXY_VERSION`.
* The vendored plugin library keeps its local hardening and gained `ClientIP` and `Deny` support (see `mod/zoraxy_plugin/README.md`).

## v1.2.4

* chore(deps): bump github.com/sirupsen/logrus from 1.9.4 to 1.10.2 by @dependabot[bot] in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/46
* fix(realip): prefer CF-Connecting-IP over X-Real-IP when behind Cloudflare by @BillyOne971 in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/54
* fix: index CrowdSec decisions to avoid scanning the blocklist per request by @Joonas12334 in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/50
* perf: replace prefix map with an incrementally updated prefix trie by @AnthonyMichaelTDM in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/55

## v1.2.3

- Add pre-commit hooks and .introspect validation by @AnthonyMichaelTDM in #39.
- Updated local test environment documentation by @AnthonyMichaelTDM in #38.
- Add requisite files for adding the plugin to the Zoraxy plugin store by @AnthonyMichaelTDM in #38.
- Compile the plugin for all supported platforms and architectures in the release workflow, and upload the binaries as release artifacts by @AnthonyMichaelTDM in #38.

## v1.2.2

- Updated dependencies to address security vulnerabilities by @AnthonyMichaelTDM in #37.
- Updated the bouncer's user agent to match the CrowdSec Local API's expected format by @paddy73-ch in #36.
- Replaced per-request CrowdSec Local API queries with the CrowdSec decision stream by @paddy73-ch in #35.
- Added a concurrent in-memory cache for active IP and CIDR ban decisions by @paddy73-ch in #35.
- Added configurable stream update frequency, defaulting to 10 seconds by @paddy73-ch in #35.
- Retained the last known decision cache during temporary Local API update failures by @paddy73-ch in #35.

## v1.2.1

- Reworked the embedded web UI into a dedicated web module with an API-backed server by @AnthonyMichaelTDM in #11.
- Added a standalone development web server tool for UI work by @AnthonyMichaelTDM in #11.
- Improved shutdown behavior and refactored plugin configuration, dynamic capture, and signal handling into separate modules by @AnthonyMichaelTDM in #11.
- Updated the UI styling and fixed the font mismatch between the plugin and the Zoraxy dashboard by @AnthonyMichaelTDM in #13.
- Added CI workflow improvements, including linting, concurrency controls, and explicit permissions by @AnthonyMichaelTDM in #16.
- Updated documentation and dependency versions by @dependabot[bot] in #14.

## v1.2.0

- Added a basic metrics dashboard and theme-aware web UI by @AnthonyMichaelTDM in #5.
- Added a version check with rate limiting by @AnthonyMichaelTDM in #10.
- Fixed origin label handling in the web UI by @AnthonyMichaelTDM in #6.
- Improved the web UI theme integration with the Zoraxy dashboard by @AnthonyMichaelTDM in #6.
- Expanded the README and Web UI documentation by @AnthonyMichaelTDM in #9.

## v1.1.1

- Improved the web UI and added update-check support by @AnthonyMichaelTDM in #4.
- Reduced log verbosity for unknown metrics by @AnthonyMichaelTDM in #3.

## v1.1.0

- Updated release documentation and README details for the 1.1 series by @AnthonyMichaelTDM.

## v1.0.5

- Added metrics handling and Prometheus integration by @AnthonyMichaelTDM in #1.
- Added structured logging and improved debug-mode behavior by @AnthonyMichaelTDM in #1.
- Integrated metrics support into dynamic capture endpoints by @AnthonyMichaelTDM in #1.
- Updated installation and configuration documentation by @AnthonyMichaelTDM in #1.

## v1.0.4

- Improved client IP extraction logic for forwarded request headers by @AnthonyMichaelTDM.
- Reduced logging noise in normal operation by @AnthonyMichaelTDM.

## v1.0.3

- Improved IP extraction fallback behavior for X-Forwarded-For headers by @AnthonyMichaelTDM.

## v1.0.2

- Further improved real IP detection and error handling for forwarded requests by @AnthonyMichaelTDM.

## v1.0.1

- Fixed startup ordering so the configuration is loaded before serving introspection endpoints by @AnthonyMichaelTDM.

## v1.0.0

- Initial public release of the CrowdSec bouncer plugin with installation guidance, configuration support, and core blocking functionality by @AnthonyMichaelTDM.
