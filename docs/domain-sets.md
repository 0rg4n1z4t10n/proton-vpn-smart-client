# Domain sets

A domain set sends a group of domains through one Proton server. Each set
either pins a server by hand or lets its own probe pick the best one, and the
probe can run again on a schedule so the set moves when another server becomes
clearly better.

`vpnprobe watch -config sets.json` runs the probes and prints each switch.
`vpnprobe route -config sets.json www.example.ch` prints which set a host
belongs to. The apps read the same file format.

## Example

```json
{
  "defaults": {
    "transport": "udp",
    "sample": { "percent": 50 },
    "rank": { "by": "ttfb" }
  },
  "sets": [
    {
      "name": "swiss-bank",
      "domains": ["mybank.ch"],
      "interval": "10m",
      "probe": {
        "filter": { "countries": ["CH"] },
        "request": { "url": "https://www.mybank.ch/" },
        "check": { "status": ["200"] }
      }
    },
    {
      "name": "streaming",
      "domains": ["video.example.com", "cdn.example.net"],
      "interval": "5m",
      "switch": { "margin": 0.25, "rounds": 3 },
      "probe": {
        "filter": { "countries": ["US"], "cities": ["New York"] },
        "request": { "url": "https://video.example.com/api/health", "timeout": "5s" },
        "check": { "json": { "status": "^ok$" } },
        "rank": { "by": "total" }
      }
    },
    {
      "name": "everything-else",
      "domains": ["*"],
      "server": "NL#40",
      "probe": { "request": { "url": "https://example.com/" } }
    }
  ]
}
```

## Fields

Top level:

- **defaults**: a probe whose fields fill in any field a set's probe leaves
  empty.
- **sets**: the domain sets, at least one.

Each set:

- **name**: shown in output; must be unique.
- **domains**: a domain covers itself and its subdomains (`example.com`
  covers `www.example.com`). The most specific match wins, and `"*"` catches
  every other host.
- **server**: pin the set to this server (like `CH#12`). The probe still runs
  for information if it has a URL, but never moves a pinned set.
- **probe**: how to pick the server; the same fields as `vpnprobe probe -spec`
  (below).
- **interval**: how often to probe again, like `"5m"`. Leave it out to probe
  once.
- **switch**: when a new winner replaces the current server.
  - **margin**: the challenger must beat the current server by this share of
    its value. Default 0.15 (15%).
  - **rounds**: the same challenger must win this many runs in a row.
    Default 2.
  - **fail_rounds**: move right away once the current server has failed this
    many runs in a row. Default 1.

A probe:

- **filter**: `countries` (exit country codes), `cities`, `servers`
  (names), `require` and `exclude` (features such as `p2p`, `streaming`,
  `tor`, `secure-core`, `ipv6`), `max_load` (percent), `max_tier`. By default only
  servers your plan can use are considered. `protocol` keeps only servers
  that take `wireguard-udp`, `wireguard-tcp`, `wireguard-tls`, `openvpn-udp`,
  `openvpn-tcp` or `ikev2`; the probe still runs over WireGuard to the same
  machine, and results include its entry address for that protocol.
- **request**: `url` (required), `method`, `headers` (`{"Name": ["value"]}`),
  `body`, `timeout`, `insecure`, `follow_redirects`.
- **check**: what makes an answer pass. `status` (`"200"`, `"2xx"`,
  `"200-299"`; default 2xx and 3xx), `headers` (`{"Name": "regex"}`), `body`
  and `body_not` (regex), `json` (`{"path.to.value": "regex"}`),
  `max_latency`.
- **rank**: `by` is `connect`, `ttfb` (default), `total`, `handshake`,
  `size`, `status`, `load` or `score` (Proton's own server score); `order` is `asc` (default, lower wins) or
  `desc`; `aggregate` is `median` (default), `mean`, `min`, `max` or `p90`.
- **sample**: `percent` of the matching servers to probe (default 50), or an
  exact `count`; `strategy` is `random` (default), `score` or `load`; `seed`
  makes a random sample repeatable.
- **transport**: `udp` (default), `tcp` or `tls` (Stealth).
- **port**, **attempts** (default 3), **concurrency** (default 4),
  **handshake_timeout** (default 8s).

Times are written like `"10s"`, `"5m"` or `"1h"`.
