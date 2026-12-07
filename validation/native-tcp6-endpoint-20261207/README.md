# Native seven-protocol endpoint evidence

This qualifies native HIA composition of the bounded TCP6 owner with the six
existing stateless protocols, including atomic UDP6. Full Linux acceptance stays
**HOLD**. No socket ABI, elapsed-time source, automatic retransmission, active
open, connection table, congestion controller or general IPv6 extension support
is inferred from this evidence.

## Final preserved execution

The campaign at source parent `2769667c02b8910487e495260be3f76df66bdcd3`
bound **50** actual local inputs before and after execution. Its HIA source was
compiled twice under empty PATH and retained byte-identical linked text. The
complete standalone TCP body and the six-protocol source suffix are checked
against the exact intended composition: one renamed internal dispatcher and
exactly six internal auxiliary-length gates changed. The old public files and
their auxiliary-view refusal remain unchanged.

Host evidence includes the **4,722** native TCP calls (2,373 responses, 1,601
accepted without output, 748 refused), **84** protected-page calls, and all old
protocol/atomic campaigns under a persistent guarded state view. The latter
cover 12,466 accepted / 18,741 refused protocol inputs, 289 mixed inputs and 23
dispatch cases, plus 5,414 accepted / 1,602 refused atomic UDP6 inputs.

A dedicated **319-packet** composed transcript contains 179 TCP packets and
140 stateless packets, half positive and half refused. Stateless traffic visits
all five owner phases and makes **70** calls while TCP retains queued bytes.
Every such call preserves the complete owner record. Six further host cases
reject invalid bound peer metadata. Eleven independently compiled controls are
detected, including the three composition-specific routing/state/auxiliary-gate
errors.

The final device campaign executes **24** actual runs: PC and Q35 positive
sources, and the eleven controls on each machine. Every run finishes normally
with exit 33 and consumes all 319 inputs. Each positive run returns **222** exact
Ethernet responses and **320** exact original status/guarded 640-byte records,
including native initialization. RX/TX rings wrap 19/13 times. Native PCI and
multicast observers each check their ten and six actual calls. Timeout,
compilation failure and generic CPU crashes cannot count as control detection.

These are finite fixture counts, not production coverage percentages.

## Original archive

`native-original.tar.xz` contains the entire original
`build/tcp-endpoint-final-r2/` directory, including source copies and native
objects, linked guest images, external packet records, complete owner/PCI/
multicast binary observations, serial logs, and the final report/environment.
It was compressed and written to durable scratch by the same process immediately
after testing, before that process returned, then uploaded and Git-blob-checked.

Archive size: **923,004 bytes**. SHA-256:
`db84b209e9f2618e7ca45177bef3742dbcfd79c6ced2e93d2dae7fb140e853a1`.
Git blob: `34a46a3d9bb3d9d52f6bcf0a208f8d400041b69f`.

`summary.json` records the qualified source hash, counts and inheritance checks.
`environment.json` records the actual invocation, Core compiler and QEMU hashes.
An earlier campaign printed 24 PASS results but lost its original directory
during executor reclamation; those console-only results are **not included** in
the final qualified counts or substituted for this archive.

## Reproduction and limits

Use `make test-net-tcp6-endpoint-native` for host checks or
`make test-net-tcp6-endpoint` for host plus all actual devices/controls, after the
parent Makefile includes `tools/net_tcp6_endpoint.mk`. Supply the locked Core,
kernel compiler directory and QEMU through the existing variables. The dedicated
workflow watches all 50 bound inputs plus Make/bootstrap entry points.

The successful path uses a real external Ethernet peer. The separately attempted
Linux socket route through passt remains **BLOCKED** by `AF_NETLINK` `EPERM`,
with zero guest socket connections credited. The polling caller serializes
owner access. A positive protocol result reserves output; native queue
submission and hardware completion are separate observed operations. Recovery
from publication failure, packet loss or missing ACK is future explicit work.

## Main integration

A fresh top-level `test-net-tcp6-endpoint` run repeats all native host checks
and all 24 device cases. `main-integration.json` binds the complete originals,
full report, original-file manifest and root source/contract review. All 50
inputs were reread; the two workflow-only differences add exact workspace
trust. This does not claim any additional Linux scope or a guest socket ABI.
