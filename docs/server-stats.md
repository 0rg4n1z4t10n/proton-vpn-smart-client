# Server stats

Proton's server list gives each server's load and score only. SmartVPN
adds the rest itself. What each one costs:

| Stat | How it's measured | Cost |
| --- | --- | --- |
| Load | Proton's server list | Nothing extra. |
| Ping | When a country is opened, the engine times a TCP connection to each server's entry address on port 443 (a refused connection counts too: it is one round trip). | One connection per server, no key, no session, a few hundred bytes. While the VPN is on, a ping can include the trip through the VPN where the engine can't send it around the tunnel. |
| Probe | The last result of your probe for each server it tried. | Nothing extra; probes run on their own schedule. |
| now ↓ ↑ | Live traffic on the servers your routes use, from the tunnel's byte counters. | Nothing extra. |
| ↓ ↑ (speed test) | On request (speedometer button; on Apple TV press and hold a server). Tests wait in a queue and run one at a time; pressing the button again removes a queued test or stops the running one. Each test is a short tunnel to that server with the probe key, then a download and an upload for up to 6 seconds each from Cloudflare's public speed test (speed.cloudflare.com), which only sees the VPN server's address. | About 15 seconds and up to 35 MB. No new key or certificate: one key works on every server, and tests use the second (probe) key the app already has, so the live connection keeps its own. One test at a time. |

Each country shows available/total servers: the servers your plan can use now (online and in the plan) out of all of its servers. The Locations filter (the funnel button) adds countries and servers outside your plan to the lists.
