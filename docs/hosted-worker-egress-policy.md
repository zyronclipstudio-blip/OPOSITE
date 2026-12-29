# Hosted worker outbound-network policy

## Current decision

Hosted command execution is **disabled by default**. OPOSITE's hosted worker launches third-party scanner processes. A target hostname can resolve to a public address during validation and to a private, loopback, link-local or metadata address when the child process later connects. A check performed before process launch is not a connection-time egress control.

Railway's current outbound-network documentation lists Static Outbound IPs and optional outbound IPv6, but neither restricts destinations. Railway's technical response states that private, loopback, link-local and metadata-style destinations are not blocked by default and that destination filtering must happen in the application at connection time.

References:
- https://docs.railway.com/networking/outbound-networking
- https://station.railway.com/questions/technical-clarification-outbound-ipv6-80095c60
- https://docs.railway.com/platform/use-cases (Railway recommends Cloudflare or an external load balancer/L7 firewall for firewall-style traffic controls).

## Fail-closed behavior

The worker reads `OPOSITE_REMOTE_EGRESS_FILTER_VERIFIED`. Unless it is explicitly set to `1`, `true` or `yes`:
- `GET /health` reports `execution_enabled: false`;
- `GET /has-tool` reports every catalogued executable unavailable for hosted execution;
- `POST /execute` returns HTTP 503 before starting a child process.

This setting is an operator acknowledgement, **not enforcement**. Do not set it merely to make tools appear available. Do not enable it on Railway unless a separate network control has been installed and verified.

## Requirements before enabling hosted execution

The runtime platform must enforce outbound restrictions for the entire worker process tree, not just Python HTTP clients. The policy must cover TCP, UDP, raw sockets and DNS, and block:
- loopback, private, link-local, carrier-grade NAT, multicast and reserved IPv4 ranges;
- IPv6 loopback, unique-local, link-local, multicast, reserved and IPv4-mapped private destinations;
- cloud metadata endpoints and provider-specific internal addresses.

The enforcement must happen at connection time and prevent child processes from bypassing it with direct IP literals, alternate DNS resolvers, custom ports, raw sockets or their own networking libraries. DNS answers must be checked for both A and AAAA records, and a DNS rebinding test must demonstrate that a hostname cannot switch from a public result to a non-public address between validation and connection.

Required acceptance tests on the actual worker host:
1. A public IPv4 and public IPv6 destination remains reachable.
2. Private, loopback, link-local, metadata and reserved IPv4/IPv6 destinations are denied for TCP and UDP.
3. A mixed public/private DNS response is denied.
4. A controlled DNS-rebinding test is denied at connection time.
5. The denial still holds for a spawned child process and for a direct-IP connection.
6. The worker health endpoint reports execution enabled only when the network policy is active.

Until those tests pass on the real host, leave the flag unset and use OPOSITE's local Windows execution path. CI cannot prove the Railway host's network policy.
