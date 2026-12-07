# Qualified native IPv6 UDP atomic-fragment checkpoint

Status: **PASS for the bounded atomic-fragment UDP6 endpoint described below.**
Whole-project Linux acceptance remains **HOLD**. Linux raw-socket receive
comparison is **BLOCKED** by `EPERM` in this environment and receives no credit.

The implementation extends the qualified direct-UDP6 checkpoint
`fdeaa79c89061908e0ac5aebf02013d3a8f63f93`. It accepts the header sequence IPv6,
one Fragment header, UDP when Fragment Offset=0 and M=0. It validates a complete
UDP echo request to the owned address/port, processes each such packet in
isolation, and emits a normal UDP6 reply with no Fragment header. Reserved
fields are ignored on receive. Non-atomic fragments, other extension chains,
general reassembly, socket syscalls and IRQ service are outside this checkpoint.

## Final evidence

`atomic-final-original.tar.xz` contains the complete, unedited
`build/atomic-device-r2/` output directory: original JSON report, fresh wire
inputs and outputs, serial/stderr logs, generated source for every mutant,
native objects and shared libraries, linked guest images and text-identity
receipts. The final campaign freezes and rechecks **36 source/lock files**,
including the actual local Python modules loaded by the inherited oracles.

The same HIA source bytes were compiled twice with empty `PATH`. Host shared
library and linked guest text were compared with the actual compiler object.
`environment.json` records the executed command, compiler identities, actual
QEMU binary digest and the transparent QEMU wrapper. The kernel compiler
receipt comes from its validated bootstrap, not a hand-written success flag.

| Check | Actual final result |
| --- | --- |
| Standalone atomic UDP6 packet cases | 5,414 accepted; 1,602 refused |
| Composed endpoint atomic UDP6 packet cases | 5,414 accepted; 1,602 refused |
| Read-only and protected-page calls | 82 per entry, 164 total |
| Inherited standalone direct-UDP6 packet campaign | 2,907 accepted; 1,768 refused |
| Inherited six-protocol packet campaigns | 12,466 accepted; 18,741 refused |
| Additional inherited mixed/dispatch cases | 289 mixed inputs; 23 dispatch refusals |
| Compiled atomic-fragment mutation controls | 10 detected on host; each also detected on PC and Q35 |
| Actual final QEMU executions | 24: standalone, composed and 10 mutants, each on both boards |
| Each of four positive QEMU runs | 129 consumed inputs; 65 exact replies; 64 drop/recovery pairs |
| RX/TX ring wraps per positive run | 8 / 4 |

Every positive composed run includes 28 valid atomic requests and recovery
traffic for ARP, IPv4 UDP, ICMPv4, ICMPv6, Neighbor Discovery and direct IPv6
UDP. Packet bytes are generated after the guest reports readiness; the report
retains the random seed and all wire bytes. Every mutation run must complete
normally with exit code 33 and all 129 input frames consumed, then differ from
the independent expected packet stream. A timeout or unrelated guest failure
does not count as mutation detection.

The ten controls break M/offset checks, reserved-bit handling, Fragment Next
Header admission, checksum span or pseudo-length, transport-copy offset,
reply payload length or Next Header, and combined-entry fragment dispatch.
The packet oracle independently parses network-order fields and reconstructs
the expected reply. [review.md](review.md) records a separate source/edge-case
review; it adds no test-call counts.

## Reproduce

The original command, with environment-specific paths, is preserved in
`environment.json`. The portable command is:

```sh
python3 tests/test_net_udp6_atomic.py \
  --core-compiler /path/to/native-compiler \
  --compiler-dir /path/to/kernel-compiler \
  --qemu /path/to/qemu-system-x86_64 \
  --output build/atomic-device-new
```

The output path must not already exist. The Make targets are supplied by
`tools/net_udp6_atomic.mk`: `test-net-udp6-atomic-native` and
`test-net-udp6-atomic`. Main integration must include that fragment from the
top-level Makefile. Both network workflows include the new test and Make
fragment in their push/PR dependency paths; the endpoint workflow also runs
the device campaign and retains its report.

## Archive identities and staged history

| Archive | Bytes | SHA-256 |
| --- | ---: | --- |
| `atomic-final-original.tar.xz` | 1,035,404 | `9aee9ba7e6449984e1c6e2319ce107d9474a9f8d872384e8325b39099c68e22e` |
| `atomic-native-device-original.tar.xz` | 1,068,960 | `37c122b1553f6b2c5662c07485558d886533fa0eeebb1d62e52e6d83ab6e35dc` |

The earlier archive retains `build/atomic-host-r1/` and
`build/atomic-device-r1/`, which passed with the same HIA implementation. The
final run expanded the test's dependency manifest from 17 to 36 source/lock
files; the behavior and byte oracle did not change. The earlier 24 device
runs are preserved for audit and **are not added to the final qualification
counts**. `host-before-device.json` is the earlier host-only staged report.
The initial uncompiled WIP commits remain available in branch history. Two
execution-environment resets occurred during development; no interrupted or
lost output is reported here as completed device evidence.

The standards boundary is documented in
[`docs/net-udp6-atomic-native.md`](../../docs/net-udp6-atomic-native.md):
[RFC 6946 section 4](https://www.rfc-editor.org/rfc/rfc6946.html#section-4),
[RFC 8200 section 4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5)
and [section 8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1).
