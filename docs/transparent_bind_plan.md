# Transparent bind plans for IPv4 TCP listeners

An application sets `IP_TRANSPARENT` on its listening socket and binds the address and port on which it accepts connections. A transparent bind plan associates that endpoint with additional TCP ports and IPv4 address ranges on the wire. For example, a proxy bound to `0.0.0.0:15001` can accept connections to `203.0.113.7:443` arriving on an offloaded ingress device. The accepted socket sees the original service address and port. Ordinary local delivery to the listener’s bind port continues.

Set `IP_TRANSPARENT` before calling `listen()`. XLIO reads the option when it registers the listener’s receive rules. Detecting later changes to the option for transparent admission is unsupported, including changes through a duplicate file descriptor. Clearing the option leaves existing rules eligible to admit new connections. Setting it on an already registered ordinary listener does not add transparent rules.

The published plan groups wire entries by listener address and port. It keeps discovered firewall DROP ranges separately because they also restrict fallback for ports with no listener entry. The tuning report lists each wire entry with its listener endpoint and origin.

## Choosing the source

| Structured XLIO configuration | Legacy environment variable | Default |
|---|---|---|
| `network.protocols.tcp.transparent.enable` | `XLIO_TCP_TRANSPARENT_ENABLE` (0 or 1) | `true` |
| `network.transparent.bind_plan_file` | `XLIO_TRANSPARENT_BIND_PLAN_FILE` | Empty string |

The transparent bind plan file setting applies to the whole process. The TCP enable setting controls whether transparent TCP listeners use that plan.

With the empty default path, XLIO reads the nftables and legacy IPv4 mangle tables when steering first needs rules for an eligible transparent IPv4 TCP listener. For an ordinary XLIO application, this happens during `listen()`. Envoy records the listener first. Its first worker to register an eligible listener takes the snapshot. Other workers that need rules during the scan wait for that result. All rings use the same published snapshot for later listeners, including a successful empty scan. Permission denial terminates the process before publication. Changes to the tables take effect the next time the application starts. An application using only ordinary listeners performs zero scans.

Before querying nftables, discovery checks for the loaded `nf_tables` module or a built-in backend. Before querying legacy IPv4 mangle, it checks `/proc/thread-self/net/ip_tables_names` for the exact table name in the calling thread’s network namespace. It skips absent backends and unregistered tables.

A successful scan with no usable TPROXY redirects publishes an empty plan with bound-port fallback disabled. Ordinary local delivery remains available. When the plan contains at least one redirect, a wildcard-bound listener without a matching automatic target may capture its own bound port on eligible interfaces. XLIO suppresses that broad fallback on an interface when a discovered redirect already selects that wire port, including an all-port redirect, or a reachable firewall DROP covers any traffic on the port. This decision uses the complete saved policy, so opening an unrelated listener first cannot give it ownership of a port assigned to a later listener.

Set an absolute file path to supply the transparent bind plan manually. XLIO reads the entire file during library initialization. Use `XLIO_USE_NEW_CONFIG=1` and `XLIO_CONFIG_FILE` to point at a main XLIO configuration such as the one below, or set the legacy environment variable `XLIO_TRANSPARENT_BIND_PLAN_FILE=/etc/xlio/transparent-bind-plan.json`.

```json
{
  "network": {
    "transparent": {"bind_plan_file": "/etc/xlio/transparent-bind-plan.json"},
    "protocols": {
      "tcp": {
        "transparent": {
          "enable": true
        }
      }
    }
  }
}
```

Setting `enable` to `false` skips both readers.

## Manual file version 1

This example is the complete contents of `/etc/xlio/transparent-bind-plan.json`. It adds HTTP and HTTPS from one client subnet to one service subnet on the ingress device `sf-in`. A non-local destination on port 15001 is outside this plan, even though the proxy binds that port.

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

Every field shown is required. The reader rejects unknown fields, validates the entire file, and masks address bits beyond a CIDR’s prefix. The file size limit is 1 MiB and the total entry limit is 4096. Both the manual reader and the automatic scanner submit their completed plan to the same validator. A wildcard bind address and a specific bind address cannot share a listen port in the plan. This check includes manual listeners with an empty entry list. Wildcard and named interfaces overlap when checking ownership. On an overlapping interface, two different bind endpoints cannot claim the same fixed wire port, or both claim `"any"`, even when they use disjoint client ranges. Fixed-port and all-port entries may coexist. The fixed-port registration takes precedence for its wire port.

The process uses a single immutable copy of the file until exit. If XLIO cannot open or read the configured file, it logs a warning and continues with ordinary local delivery. Malformed JSON, invalid field values, or a manual plan that fails validation cause XLIO to log the path and reason and exit during initialization. For conflicting owners the diagnostic identifies both locations. Correct the file and restart the application. Selecting a manual file always skips automatic discovery.

If the automatic scanner produces a plan that fails the same validation, XLIO logs the reason and publishes an empty plan with bound-port fallback disabled. If automatic discovery encounters EACCES or EPERM, XLIO logs the backend, the operation and the system error, then exits with failure. Selecting a manual file skips discovery.

A connection accepted through a plan entry follows the same hardware rule lifetime as one accepted on the bound port. A pending connection holds the rule that admitted its SYN. In 3T mode the connection keeps this reference when the listener closes. In 5T mode the connection releases it after XLIO installs its exact hardware rule.
