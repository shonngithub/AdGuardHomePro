# Experimental DNS routing

This opt-in backend adds named groups, client policies and ordered domain rules
without embedding Clash. The original AGH behavior stays unchanged when disabled.
Open **Settings → DNS routing (Pro)** (separate from the original DNS settings). Add upstream groups, optional remote or local rule providers, policies with ordered rules, and client mappings using the native visual controls. Select Apply to draft in each editor; use Save at the bottom of the routing section to apply all changes atomically. Cancel discards unsaved changes. The Export configuration button downloads the current routing draft as a JSON file
(including groups, proxy URLs, providers, policies and client mappings). Import
configuration accepts that JSON file (maximum 2 MiB) and replaces only the routing
draft; invalid files leave it unchanged. Save applies it through the existing
authenticated API, or Cancel restores the current server configuration. The export
does not include downloaded rule files, original AGH settings or login credentials.
Keep rule subscription URLs and client addresses private. Existing IDs are fixed while editing; remove references before deleting an item. Alternatively, edit the existing AdGuardHome.yaml while stopped and restart. The original
`upstream_dns` list remains the default for clients using the legacy policy.

```yaml
dns:
  routing:
    enabled: true
    default_policy: legacy
    groups:
      domestic:
        source: inherit
      foreign:
        source: custom
        proxy: socks5://192.168.0.2:7890
        upstreams:
          - https://dns.google/dns-query
        # Optional fallbacks are local to this group, never global AGH fallbacks.
        fallbacks:
          - https://cloudflare-dns.com/dns-query
    policies:
      smart:
        - DOMAIN-SUFFIX,cn,domestic
        - DOMAIN-SUFFIX,google.com,foreign
        - DOMAIN-SUFFIX,youtube.com,foreign
        - MATCH,domestic
    clients:
      192.168.0.110: smart
      # CIDR and id:<AGH ClientID> are also accepted.
```

Existing custom client upstreams, configured domain-specific upstreams, single
label/local/ARPA names and PTR queries retain the original AGH path. The
client ID takes priority over the longest matching client IP prefix. Unknown
clients use default_policy, which defaults to legacy. All policies end in MATCH.
Supported rules: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-REGEX (Go RE2),
GEOSITE, RULE-SET, MATCH. Ordered first match wins.

Optional local providers (mounted read-only in Docker; absolute paths inside the
container). The provider ID is the rule operand; the GeoSite category is
configured independently.

```yaml
providers:
  cn:
    path: /opt/adguardhome/work/geosite.dat
    format: geosite
    category: cn
  outside:
    path: /opt/adguardhome/work/outside.yaml
    format: yaml
    behavior: domain
policies:
  smart:
    - GEOSITE,cn,domestic
    - RULE-SET,outside,foreign
    - MATCH,domestic
```

YAML payload or text domain providers accept exact names and +.suffix; classical
providers accept supported DOMAIN rules without outbound targets. Unsupported
wildcards, IP/traffic rules, MRS, and GeoSite attribute selectors fail explicitly.
For a ready-to-use example, add the Loyalsoldier Clash domain provider
`https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/proxy.txt`
as a remote subscription named `proxy`, select Auto or YAML, domain behavior,
and leave GeoSite category blank. Set the update interval to 24 hours.
In the policy editor, add `RULE-SET,proxy,foreign` before `MATCH,domestic`.
Set the default policy to legacy and assign the smart policy to selected client
addresses first. The URL must be reachable from the AGH container.

Remote subscriptions accept HTTP(S) file URLs (HTTPS recommended; HTTP is intended for trusted LAN servers). Select Remote subscription, enter the URL, choose Auto/YAML/Text/GeoSite, and set the interval (default 24 hours, range 1–720 hours). Auto recognizes YAML payloads or text, or GeoSite when a category is provided. GeoSite category is entered explicitly. Behavior is domain or classical. Save downloads and validates the file even when routing is disabled. Automatic updates run while DNS routing is enabled; use Refresh subscriptions on the saved configuration to force updates. The page shows the last successful update, rule count and refresh errors.

```yaml
providers:
  outside:
    url: https://example.com/rules.yaml
    format: auto
    behavior: domain
    update_interval_hours: 24
```

Use one source only (URL or absolute path). Downloads are limited to 64 MiB,
with bounded redirects and timeouts; HTTPS certificates are validated and HTTPS
redirects cannot downgrade to HTTP. Subscription URLs are administrator-controlled
and can access trusted LAN servers. Downloaded files are parsed before atomic
replacement under the persistent work directory `data/dns-routing`. A failed
update keeps the last valid file, including after a restart, and retries after
five minutes. On first download, an invalid/unreachable provider prevents saving
the configuration. Refresh replaces only the compiled routing plan, preserving
the group's independent resolver and cache. An initial configuration without a
cached file needs network access from the container. No Clash core is added.
GeoSite uses the common protobuf GeoSiteList format. It is not a full Clash
configuration importer.

Each group uses an independent listener-free dnsproxy resolver, isolating its
cache and fallback; group cache allocation divides the existing global cache
size among groups (additional budget separate from legacy cache, ECS can add
subnet cache). Optimistic refresh and pending-request coalescing are disabled
for groups in this experimental implementation. No dnsproxy fork or new Go
module dependency. Query log details show the actual upstream, selected policy and group (including cached responses). Invalid configurations are rejected before replacing running group resolvers. Native visual configuration forms are provided. Inherited groups reuse the original AGH resolver and cache; custom groups continue to own independent resolvers and caches.

For the above example, configure the domestic upstreams in the original AGH DNS settings and choose **Inherit original AGH DNS settings** for the domestic group. The foreign group uses **Custom DNS servers**, SOCKS5 (or HTTP CONNECT), and the LAN proxy's numeric IP and port. Clash does not need to expose a DNS listener. AGH sends RFC 8484 HTTPS DNS-message queries itself, with TLS verification, while the proxy resolves the DoH hostname and establishes the remote connection. Both primary and fallback endpoints use the same proxy; no direct fallback, local bootstrap or HTTP redirects are allowed. Proxied groups support HTTP/1.1 and HTTP/2, not H3/DoQ/DoT/plain DNS or proxy credentials. If global fastest-address mode is selected, proxied groups use parallel upstreams instead of directly probing returned IPs. The configured proxy controls its own downstream routing; choose an appropriate Clash outbound.

Older direct custom groups continue to work without source/proxy fields. A LAN Clash DNS listener remains optional when using a direct DNS group (it must return real IPs and not forward back to AGH). Addresses above are examples. DNS routing does not control device gateways or actual application
traffic. Direct numeric self-listener references are rejected; administrators
must avoid indirect DNS loops and configure local names in AGH. Keep a backup
before enabling, use a separate preview container and verify with distinct
clients. Feature is experimental; test against your LAN before replacing production DNS.

Docker builds use GitHub Actions. Each image has a unique version tag (run number, attempt, short commit SHA), and the image tarball is retained as an Actions artifact.

The authenticated routing API uses separate routes, as required by AGH's
path-only registrar: GET `/control/dns_routing` and POST
`/control/dns_routing_config`. The WebUI uses the same routes. GET `/control/dns_routing_status` reports remote providers and POST `/control/dns_routing_refresh` refreshes saved subscriptions. Both have unique paths. Before publishing,
CI installs the built container in empty directories, signs in, reads and saves
a routing configuration, then restarts and verifies the persisted configuration.
