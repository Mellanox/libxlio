# Transparent bind plans for IPv4 TCP listeners

An application sets `IP_TRANSPARENT` on its listening socket and binds the address and port on which it accepts connections. A transparent bind plan associates that endpoint with additional TCP ports and IPv4 address ranges on the wire. For example, a proxy bound to `0.0.0.0:15001` can accept connections to `203.0.113.7:443` arriving on an offloaded ingress device. The accepted socket sees the original service address and port. Ordinary local delivery to the listener’s bind port continues.

Set `IP_TRANSPARENT` before calling `listen()`. XLIO reads the option when it registers the listener’s receive rules. Detecting later changes to the option for transparent admission is unsupported, including changes through a duplicate file descriptor. Clearing the option leaves existing rules eligible to admit new connections. Setting it on an already registered ordinary listener does not add transparent rules.

The listener uses the same receive interfaces as a flow-based TCP listener. A bind to a specific local IPv4 address confines additional rules to that address’s interface. Entries naming another interface are ignored for this listener. An interface selector of `"*"` applies only to the bound interface. A bind to `0.0.0.0` allows matching entries on all eligible interfaces. A socket with `SO_BINDTODEVICE` installs only its ordinary bind rule.

XLIO prepares the TCP listener and its callbacks before it attaches the receive rules. Each ring can deliver a matching SYN as soon as it installs the corresponding registration. This can happen while the listener is attaching rules on another ring or before the kernel `listen()` returns. Flow-based listeners also receive traffic as each rule is installed.

The published plan groups wire entries by listener address and port. Each entry describes traffic the listener can accelerate. The scanner applies firewall DROP rules while compiling entries. The tuning report lists each entry and its origin. It also exports the effective entries together in the manual JSON format.

## Choosing the source

| Structured XLIO configuration | Legacy environment variable | Default |
|---|---|---|
| `network.protocols.tcp.transparent.enable` | `XLIO_TCP_TRANSPARENT_ENABLE` (0 or 1) | `true` |
| `network.transparent.bind_plan_file` | `XLIO_TRANSPARENT_BIND_PLAN_FILE` | Empty string |

Use `0` to disable transparent TCP and `1` to enable it in the legacy environment variable. XLIO reads this variable as an integer. Both `true` and `false` convert to zero and disable the feature. Use the JSON booleans `true` and `false` in the structured configuration.

The transparent bind plan file setting applies to the whole process. The TCP enable setting controls whether transparent TCP listeners use that plan.

With the default empty path, the first eligible transparent IPv4 TCP `listen()` obtains a snapshot of the nftables and legacy IPv4 mangle tables. This happens before the call returns, including in Envoy when a worker installs the hardware rules later. Concurrent eligible calls wait. All later calls use the same result. If automatic discovery cannot read the tables or runs out of memory, each eligible `listen()` returns `-1` and sets `errno` to the saved error. For example, a permission error sets `errno` to `EACCES` or `EPERM`. Ordinary listeners can still listen.

If the scan completes but the plan fails validation, XLIO keeps ordinary local delivery. Unsupported firewall rules do not cause a discovery error. XLIO can still use entries from independent, supported rules. See below for manual file errors.

Changes to the tables take effect the next time the application starts. An application using only ordinary listeners performs zero scans.

Before querying nftables, discovery checks for the loaded `nf_tables` module or a built-in backend. For legacy IPv4 mangle, discovery first reads `/proc/thread-self/net/ip_tables_names` in the calling thread’s network namespace. If the file is readable, discovery queries the table only when the list contains the exact name `mangle`.

If the list is missing or unreadable, discovery checks `/sys/module/iptable_mangle`. This lets a non-root process with `CAP_NET_ADMIN` read the rules even when it cannot read the procfs file. If the module directory is absent, discovery skips the legacy query. If the directory exists, discovery queries the table. The module is shared by all network namespaces, so this query can create an empty legacy table in the caller’s namespace when another namespace loaded the module. A permission error from the table query still reaches `listen()`.

If a successful scan finds no usable TPROXY redirects, the plan is empty. An eligible transparent listener with no matching entry keeps its ordinary local bind rules. XLIO logs one warning per bound IPv4 address and port in each process. To suppress this warning for a specific listener, declare its exact bind address and listen port with `"entries": []` in the manual plan. Only explicit entries authorize additional transparent steering. For example, another listener’s redirect cannot cause XLIO to steer non-local traffic to this listener’s bind port.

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
| `bind_address` | IPv4 target address. A concrete target selects a socket bound to that address or to `0.0.0.0`. A target of `0.0.0.0` selects only a wildcard-bound socket. |
| `listen_port` | Integer from 0 through 65535. A nonzero value selects that listener port. Zero preserves the wire port, so the socket’s bound port must equal the packet’s destination port. For example, with `listen_port: 0` and `wire_port: 443`, only a listener on port 443 can match. With `wire_port: "any"`, each matching listener can accept its own port. |
| `entries` | Array of additional wire traffic selectors for this endpoint. An empty list leaves the listener with ordinary local delivery. |
| `interface` | Exact Linux ingress interface name or `"*"` for all eligible ingress interfaces. Interface names are limited to 15 bytes. |
| `wire_port` | TCP destination port as an integer from 1 through 65535, or the string `"any"` for all destination ports. Numeric zero is invalid in the file. |
| `source` | IPv4 client CIDR. Use `/32` for a single address and `0.0.0.0/0` for any source. |
| `destination` | IPv4 service CIDR on the wire. The ingress interface can receive traffic for a service address outside its own subnet. |

Every field shown is required. The reader validates the entire file and rejects unknown fields. Each source and destination subnet must have all host bits set to zero. For example, use `192.0.2.0/24`. The reader rejects `192.0.2.7/24` as an invalid subnet. The file size limit is 2 MiB and the total entry limit is 4096. Both the manual reader and the automatic scanner submit their completed plan to the same validator. A wildcard bind address and a specific bind address cannot share a listen port in the plan. This check includes manual listeners with an empty entry list. Wildcard and named interfaces overlap when checking ownership. On an overlapping interface, two different bind endpoints cannot claim the same fixed wire port, or both claim `"any"`, even when they use disjoint client ranges. Fixed-port and all-port entries may coexist. The fixed-port registration takes precedence for its wire port.

The process uses a single immutable copy of the file until exit. If XLIO cannot open or read the configured file, it logs a warning and continues with ordinary local delivery. Malformed JSON, invalid field values, or a manual plan that fails validation cause XLIO to log the path and reason and exit during initialization. For conflicting owners the diagnostic identifies both locations. Correct the file and restart the application. If XLIO cannot initialize the plan cache, for example because it runs out of memory, it logs the error and exits during initialization. Selecting a manual file always skips automatic discovery.

To replay a completed scan, copy the JSON object following `transparent_bind_plan_json: ` from the tuning report into a file. Configure that file as the manual transparent bind plan and restart the application. The same entries select the same listener endpoints and wire traffic. If the scanner omitted unsupported firewall regions, the exported plan contains only the entries it could prove. Rule origins, status and diagnostics stay in the report. A failed scan has no JSON export.

A connection accepted through a plan entry follows the same hardware rule lifetime as one accepted on the bound port. A pending connection holds the rule that admitted its SYN. In 3T mode the connection keeps this reference when the listener closes. In 5T mode the connection releases it after XLIO installs its exact hardware rule.
