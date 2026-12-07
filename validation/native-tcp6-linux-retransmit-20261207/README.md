# Native TCP6 recovery against real Linux sockets

The final main Make execution passes the selector campaign and all four actual
Linux/HeptaKernel pairs. Every pair echoes 1095 binary bytes, requests a
512-byte EOF read and closes. All eight VMs exit with status 33. Full Linux
acceptance remains **HOLD**.

| Executed scope | Retained result |
| --- | --- |
| Native TX classification | 79 cases, five compiled controls, six protected-memory calls |
| SYN loss on PC and Q35 | One attributable native timeout recovery per pair |
| Data and FIN loss on PC and Q35 | Two attributable native timeout recoveries per pair |
| Actual device observations | 624 PIT IRQs, 60 TX/DD records, 36 tracked flights and 24 untracked outputs |
| Original packet losses | Eight original frames explicitly discarded by the relay |

`summary.json` records the bounded totals. `selector-report.json.gz` and
`linux-report.json.gz` retain the complete reports. `originals.tar.xz` holds
351 original files, including commands, source snapshots, native objects,
executed images, Linux and Hepta streams, owner/timer/TX records and CPU traces.
`manifest.json.gz` binds every payload by byte count and SHA-256. The archive
SHA-256 is `12d8e59c91618a022f8ef4fbffa1a94f7c02df79cd4f38348dbab0e75e86a0fe`.

The separate development archive retains 1100 files, including the ENOSPC
failure and the complete first-final PC causal failure. The latter completed
both VMs but could not attribute the ACK to a native timeout because an earlier
RX-driven SYN-ACK had been forwarded. Neither failure receives passing credit.
The final SYN rule drops the connection's nonzero-flow-label SYN-ACKs, bounded
at eight; a zero-label Linux SYN, identity change or ninth drop fails. This is
a controlled field-selective loss experiment, not arbitrary-loss qualification.

The root reviewer independently reread all 1451 final/development payloads,
the live 86 Linux and 48 selector inputs, and all six causal chains from their
raw binary records. It imports no campaign oracle. Its review joins original
loss, native POLL and conservative deadline, new generation, the retained
submission ticket, DMA DD, first forwarded retry and the Linux ACK's actual
owner-UNA advancement. The script and result are retained separately as
`root-review.py` and `root-review.json`; they add zero VM executions.

To replay that archive review, run:

```sh
python3 -B validation/native-tcp6-linux-retransmit-20261207/root-review.py
```

`--check-live` additionally requires the current source tree to equal the
historical execution inputs, including its main Makefile. Later unrelated Make
integration may change that file without changing the retained execution.

The [component contract](../../docs/native-tcp6-linux-retransmit.md) documents
full reproduction and limits. The selector accepts trusted native outputs;
NIC completion remains polling and Linux starts after the native ready signal.
General boot traffic, concurrent delayed-DD/ACK schedules, timer-plus-NIC-INTx
service, Hepta socket syscalls, congestion control, SMP and physical hardware
remain outside this checkpoint.
