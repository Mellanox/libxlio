# IPv4 transparent TCP listener bind plans

An application sets `IP_TRANSPARENT` on its listening socket and binds the address and port on which it accepts connections. A bind plan associates that endpoint with additional TCP ports and IPv4 address ranges on the wire. For example, a proxy bound to `0.0.0.0:15001` can accept connections to `203.0.113.7:443` arriving on an offloaded ingress device. The accepted socket sees the original service address and port. Ordinary local delivery to the listener’s bind port continues.

## Choosing the source

| Structured XLIO configuration | Legacy environment variable | Default |
|---|---|---|
| `network.protocols.tcp.transparent.enable` | `XLIO_TCP_TRANSPARENT_ENABLE` (0 or 1) | `true` |
| `network.protocols.tcp.transparent.bind_plan_file` | `XLIO_TCP_BIND_PLAN_FILE` | Empty string |

With the empty default path, XLIO reads the nftables and legacy IPv4 mangle tables when steering first needs rules for an eligible transparent IPv4 TCP listener. For an ordinary XLIO application, this happens during `listen()`. Envoy records the listener first. Its first worker to register an eligible listener takes the snapshot. Other workers that need rules during the scan wait for that result. All rings use the same process-wide snapshot for later listeners, including when the tables were empty or the scan failed. Changes to the tables take effect the next time the application starts. An application using only ordinary listeners performs zero scans.

A wildcard-bound listener without a matching automatic target may capture its own bound port on eligible interfaces. XLIO suppresses that broad fallback on an interface when a discovered redirect already selects that wire port, including an all-port redirect, or a reachable firewall DROP covers any traffic on the port. This decision uses the complete saved policy, so opening an unrelated listener first cannot give it ownership of a port assigned to a later listener.

Set an absolute file path to supply the bind plan manually. XLIO reads the entire file during library initialization. Use `XLIO_USE_NEW_CONFIG=1` and `XLIO_CONFIG_FILE` to point at a main XLIO configuration such as the one below, or set the legacy environment variable `XLIO_TCP_BIND_PLAN_FILE=/etc/xlio/bind-plan.json`.

```json
{
  "network": {
    "protocols": {
      "tcp": {
        "transparent": {
          "enable": true,
          "bind_plan_file": "/etc/xlio/bind-plan.json"
        }
      }
    }
  }
}
```

Setting `enable` to `false` skips both readers.

## Manual file version 1

This example is the complete contents of `/etc/xlio/bind-plan.json`. It adds HTTP and HTTPS from one client subnet to one service subnet on the ingress device `sf-in`. A non-local destination on port 15001 is outside this plan, even though the proxy binds that port.

```json
{
  "version": 1,
  "listeners": [
    {
      "bind_address": "0.0.0.0",
      "listen_port": 15001,
      "entries": [
        {
          "interface": "sf-in",
          "wire_port": 80,
          "source": "198.51.100.0/24",
          "destination": "203.0.113.0/24"
        },
        {
          "interface": "sf-in",
          "wire_port": 443,
          "source": "198.51.100.0/24",
          "destination": "203.0.113.0/24"
        }
      ]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `version` | Integer `1`. |
| `listeners` | Array of distinct application bind endpoints. An empty array adds no steering rules. |
| `bind_address` | IPv4 address exactly as bound by the socket. `0.0.0.0` selects only wildcard-bound sockets. A concrete address selects sockets bound to that address. |
| `listen_port` | Actual bound port as an integer from 1 through 65535. A socket that requested an ephemeral port matches its assigned port. |
| `entries` | Array of additional wire traffic selectors for this endpoint. An empty list leaves the listener with ordinary local delivery. |
| `interface` | Exact Linux ingress interface name or `"*"` for all eligible ingress interfaces. Interface names are limited to 15 bytes. |
| `wire_port` | TCP destination port as an integer from 1 through 65535, or the string `"any"` for all destination ports. Numeric zero is invalid in the file. |
| `source` | IPv4 client CIDR. Use `/32` for a single address and `0.0.0.0/0` for any source. |
| `destination` | IPv4 service CIDR on the wire. The ingress interface can receive traffic for a service address outside its own subnet. |

Every field shown is required. The reader rejects unknown fields, validates the entire file, and masks address bits beyond a CIDR’s prefix. The file size limit is 1 MiB and the total entry limit is 4096. Wildcard and named interfaces overlap when checking ownership. On an overlapping interface, two different bind endpoints cannot claim the same fixed wire port, or both claim `"any"`, even when they use disjoint client ranges. Fixed-port and all-port entries may coexist. The fixed-port registration takes precedence for its wire port.

The process uses a single immutable copy of the file until exit. A missing file produces a warning. An invalid file produces an error with the path and validation reason. In either case the process uses ordinary local delivery and skips automatic discovery. Use a new application process to pick up corrected content. A valid file with no matching bind endpoint likewise adds no steering rules for that listener.
