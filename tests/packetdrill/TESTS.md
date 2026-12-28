# XLIO-native Packetdrill tests

The built-in case root is `tests/packetdrill/cases/`. It contains one native
regression under `xlio/`.

## LRO immediate ACK regression

`cases/xlio/lro-data-immediate-ack.pkt` checks that two back-to-back 1460-byte
segments receive a prompt cumulative ACK. It covers issue #5267303.
The XLIO configuration sidecar enables hardware LRO. It disables QUICKACK,
software GRO, and blocking RX busy polling. It sets the TCP timer to 400 ms.
The packet tolerance is 60 ms. Do not increase this tolerance or enable
QUICKACK to hide a delayed ACK.

The test needs an LRO-capable NIC. The injected segments must arrive within
its aggregation timeout, which was 32 microseconds on dor01. The original
report verified offloaded, LRO-enabled rings with regular and striding RQs.
A combined payload below one MSS is covered separately by XLIO TCP unit tests.

The test no longer calls a helper from an imported corpus. The runner saves
and sets receive-buffer limits before loading XLIO. The native test has no
external case dependency.

The sidecar enables monitoring for 64 sockets. It writes per-socket statistics
to `%RUN_DIR%/monitor_stats.log`. The runner expands `%RUN_DIR%` to the absolute
case output directory. These statistics can distinguish a single 2920-byte
receive buffer from two separate data packets. The YAML sidecar requires the
literal statistics line for 2920 bytes, one data packet, one fragment, and no
chain. The runner fails the case if that line is missing after the client exits.

## Maintain native tests

Keep native regressions in `cases/xlio/`. Add their scripts and sidecars to
`tests/Makefile.am`. Use a same-stem `.yaml` for resource requests or a temporary
`disabled: true` setting. Document a disable reason and issue number in a
comment. Use a `<name>-xlioconf.json` sidecar for test-specific XLIO settings.

