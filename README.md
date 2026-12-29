# Microscience Diagnostics for WordPress

A self-hosted WordPress edition of the [Microscience diagnostic console](https://status.microscience.nl/diagnostics/). Measurements run from the WordPress host. The console is available in English and Dutch.

[Download the WordPress plugin ZIP](https://github.com/dzaal/diagnose-tools/archive/refs/heads/wordpress-plugin.zip)

## Install

1. In WordPress, open **Plugins → Add New Plugin → Upload Plugin** and upload the ZIP.
2. Activate **Microscience Diagnostics**.
3. Open **Tools → Microscience Diagnostics**.

The console is available to administrators by default. To let visitors run checks and open shared reports, enable public access in the Tools screen. Add `[microscience_diagnostics]` to embed the console on a page. Select **Diagnostics — Blank** in the page template picker to display only the page content on a transparent background. The console itself uses a transparent background in any template. Published reports expire after seven days and follow the site's access setting.

## Shortcodes

| Shortcode | Form |
| --- | --- |
| `[microscience_diagnostics]` | All seven tools |
| `[microscience_dns]` | DNS only |
| `[microscience_ip]` | IP Lookup only |
| `[microscience_whois]` | WHOIS only |
| `[microscience_tls]` | SSL/TLS only |
| `[microscience_dmarc]` | DMARC only |
| `[microscience_smtp]` | SMTP only |
| `[microscience_page]` | Page test only |

The full shortcode also accepts a tool attribute, for example `[microscience_diagnostics tool="ip"]`. The Tools screen lists every shortcode.

## Tools

| Tool | What it shows |
| --- | --- |
| DNS | Records, TTL, DNSSEC and SPF, with separate Cloudflare and Google results |
| IP Lookup | Network, ASN, public metadata, approximate location and reverse DNS |
| WHOIS | Public registration data through RDAP, with a registry WHOIS fallback |
| SSL/TLS | Certificate validity, hostnames, chain, CAA and supported protocol versions |
| DMARC | Published policy, syntax and external reporting authorisation |
| SMTP | MX, PTR, connection timing, EHLO and STARTTLS |
| Page test | Request timing, waterfall and improvement hints, plus a screenshot when Chromium is available |

## Hosting

- Requires PHP 8.2 or newer with cURL, DOM, OpenSSL and zlib. Intl adds support for internationalised domain names.
- Probes use outbound DNS and network connections to public services. DNS uses Cloudflare and Google. IP Lookup uses IPinfo and optionally ipapi.is. The interactive location map uses OpenStreetMap.
- On Linux, supported Chromium installations enable the browser-based page test. JavaScript runs only for sites hosted on the same server. Other setups use the PHP page and resource checks.
- Set `MICROSCIENCE_REPORT_DIR` to a writable private directory outside the web root for persistent reports. By default, the plugin uses the host's temporary directory. The plugin creates a separate report subdirectory per WordPress site.
- For optional ipapi.is enrichment, enter the key under **Tools → Microscience Diagnostics → IP Lookup**. The saved key is used server-side and is never displayed. Hosts can also supply `MICROSCIENCE_IPAPI_DIR` with a private `config.json` containing `key` and `daily_limit`. The WordPress setting takes precedence over that file.
- Exclude URLs with the `microscience_diagnostics` query parameter from any server or CDN page cache. Shared report links include a snapshot of the result. Share only information you intend others to see.

The WordPress package is maintained on this branch. The [standalone PHP edition](https://github.com/dzaal/diagnose-tools/tree/main) is on `main`.

Standalone source revision for this package is [`3d2e778`](https://github.com/dzaal/diagnose-tools/commit/3d2e778c3b464c173c3a159133ad771fe8469f48).
