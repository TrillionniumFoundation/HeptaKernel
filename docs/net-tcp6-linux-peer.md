# Actual Linux userspace TCP interoperability

The unchanged native HIA polling endpoint successfully interoperates with an
actual userspace TCP socket in a second owned QEMU VM. The reference runs
upstream Linux 7.3.4, commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
tree `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`. The original campaign and
final make-target campaign each complete on PC and Q35. This qualifies a real
Linux socket counterpart; a Hepta guest socket syscall ABI remains unimplemented.

## Execution and evidence

Each VM has a real QEMU e1000 device. Two ordinary AF_UNIX socketpairs carry
QEMU's length-prefixed Ethernet streams through a host relay. The relay copies
original bytes immediately in either direction and retains both streams. It
does not construct frames, inject expected state, gate packets on completion
markers or pace the peer. No host AF_NETLINK, AF_PACKET, TAP device, privileged
network configuration or external endpoint is used.

The Linux VM uses MAC `52:54:00:12:34:57` and configures `eth0` as `fd00::1/64`
through real guest ioctl calls. Hepta keeps MAC `52:54:00:12:34:56`, address
`fd00::2` and TCP port 7. The isolated reference disables IPv6 autoconfiguration
and DAD for its assigned address. Linux still resolves Hepta through real NDP
and uses its ordinary TCP stack. TCP_NODELAY and five-second socket timeouts
bound the application probe; no packet pacing is added.

The freestanding static `/init` refuses ordinary host execution with exit 78
before filesystem, socket or privileged operations. As guest PID 1 it records
its kernel identity and original syscall returns, creates a real
AF_INET6/SOCK_STREAM socket, connects, sends and receives deterministic binary
payloads of 1, 7, 64, 511 and 512 bytes, and verifies every echoed byte. It then
calls shutdown(write), requires a 512-byte receive request to return zero
(EOF), and closes the socket. A complete exchange echoes 1,095 bytes. The host
checker independently validates original send/receive counts and EOF/close
results, in addition to the application byte comparisons.

All executable target bodies stay unchanged. The locked core compiler emits
`src/net_ethernet_tcp6_endpoint.hepta`; the ordinary kernel compiler emits the
existing queue, PCI and multicast targets. Each native object is reproduced
with empty PATH and its text remains exact after symbol renaming and linking.
The new test-only assembly derives from the existing polling fixture. It
allows hardware writes to other RX slots, records original native TX-completion
and RX-release returns, and substitutes owner CLOSED for the fixed frame-count
termination. Native completion, exact release-footprint and repeated-release
refusal checks precede that exit. It constructs no packet and implements no
TCP transition or descriptor ownership operation.

The checker first retains original execution. It then compares every selected
Linux frame with the independent endpoint model, every original native
status/state record with the model, and every original HIA output frame with
the expected reply. It also verifies guarded state, descriptor observations,
PCI/multicast observations, and both exits. Timeout or forced termination is
never success. Each qualified polling board requires both QEMU exits 33.

## Qualified observations

| Campaign | Board | Linux / Hepta exit | Linux wire frames | Native RX completions | HIA TX frames | Echoed bytes |
| --- | --- | --- | --- | --- | --- | --- |
| Original polling | PC | 33 / 33 | 19 | 15 | 13 | 1,095 |
| Original polling | Q35 | 33 / 33 | 19 | 15 | 13 | 1,095 |
| Final make polling | PC | 33 / 33 | 19 | 15 | 13 | 1,095 |
| Final make polling | Q35 | 33 / 33 | 19 | 15 | 13 | 1,095 |

Four Linux multicast frames per run are not selected by the subject NIC; they
remain in the original wire capture. Each polling run has 16 guarded owner
observations including initialization, 15 native RX-release observations and
13 TX-completion observations. All match. The maximum simultaneously completed
RX descriptors observed at the worker's sampling points is one; these runs do
not establish general concurrent input handling.

This remains one bounded request/response connection, a 512-byte queue/MSS,
no automatic Hepta retransmission and no WS/TS/SACK negotiation. It does not
qualify packet loss recovery, general sockets, arbitrary connection counts or
physical hardware. Full Linux acceptance remains HOLD.

## Separate actual INTx boundary

The same unpaced Linux application was tried against unchanged native INTx
code. The previous INTx scope permits one external frame in flight. The new
fixture changes only independent observation and CLOSED termination; native
raw entry, IRQ phase/cause guards, EOI and worker bodies are preserved.

The original PC trace fails after echoing 1 and 7 bytes. In phase 2, dispatch
reads ICR `0x3` (masked TXDW cause 1), then reads PCI status `0x80006`, whose
interrupt-asserted bit remains set. Its existing `deassert` guard rejects this
state and returns zero. The native IRQ entry traps at its zero-dispatch-result
UD2, at `0x11152e` in this image. The final observer reads newly pending RX
cause `0x80`, RDH 8, RDT 5 and TDH/TDT 6. There are six completed input frames,
seven published RX observations, five published TX completions and twelve
published IRQ records. Linux's next 64-byte receive returns `-11` after its
socket timeout; both VMs exit 35. This is an actual unsupported concurrent
arrival boundary, not an imposed host deadline.

The original Q35 schedule completes 1,095 bytes, 15 RX releases and 13 TX
completions, with both exits 33. Read-only review confirms exact original wire
and guarded owner records and the final native completion state. This one
successful schedule does not remove the PC failure or qualify generic IRQ
concurrency. Aggregate INTx status is FAIL; the independent two-board polling
qualification stays PASS. No host throttling was used to obtain either result.

## Reproduction and provenance

Use a separate network reference output directory. The mini-config is
`tests/linux_reference/tcp_peer.config`. Add only pinned `net/`,
`drivers/net/ethernet/intel/e1000/` and `drivers/net/loopback.c` to the earlier
qualified sparse source. The first build exposed the missing loopback file
and Ethernet configuration prerequisite; the original failure log is retained.

The successful build receipt in `network-build.tar.xz` records allnoconfig and
bzImage commands, tool environment and extracted development-header/library
paths. The config enables NET, INET, IPV6, PCI, ETHERNET, E1000, PROC_FS and
SYSCTL. The archive includes the original bzImage, expanded .config, mini-config,
kernel release and build logs. All 23,766 materialized source files were checked
against their pinned Git blob identities and file modes.

The qualified network bzImage SHA-256 is
`501c81eb614860681bf8156a5aa01ac35390434628c3e2a2548ade9682c4a77b`;
expanded config SHA-256 is
`97bb8e60bea3927ac244bf833ecf8b9d7fbf99f2c9710d8ba49804c1e17f7449`.
The required real QEMU executable SHA-256 is
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

```sh
make test-net-tcp6-linux-peer \
  LINUX_REFERENCE_ROOT=/absolute/pinned-linux \
  LINUX_REFERENCE_NET_BUILD=/absolute/network-build \
  QEMU=/absolute/qemu-launcher \
  LINUX_REFERENCE_QEMU_BINARY=/absolute/qemu-system-x86_64 \
  HEPTA_COMPILER=/absolute/core-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/ordinary-kernel-compiler-dir \
  NET_TCP6_LINUX_PEER_OUTPUT=/absolute/new-output-directory
```

`test-net-tcp6-linux-irq` is a separate boundary probe. It uses
`HEPTA_KERNEL_RF_COMPILER_DIR` and `NET_TCP6_LINUX_IRQ_OUTPUT` and may fail on
unsupported natural arrival timing. A successful schedule does not expand
its concurrency scope.

Evidence is under `validation/linux-tcp-peer-20261207/`. Every original campaign
was archived in the same shell process before returning its outcome. Archives
already published at checkpoint `38c7a200f4165679014337970a6d2dacd5ea8cfd`
survived a later execution-environment reset through Git; final polling and
read-only INTx review originals survived through the persistent checkpoint
archives. Complete native/compiler/input hashes are in `frozen-inputs.json`
and each archived report. No reference C or upstream Linux object joins the
HIA target.

## Independent main repeat

A fresh main Make campaign also passes PC/Q35, two independent VM pairs, with
all five real socket rounds and a 512-byte EOF request returning zero. Every
wire byte, complete owner record and descriptor release observation matches.
The 116 manifested raw files plus their manifest are retained in
`main-originals.tar.xz`. All 13 original source inputs and 44 root inputs are
reread. The unchanged Linux bzImage/config are bound to the original build
archive; the restored sparse source checkout has only three materialized files
and is not presented as a new full source build.

Independent replay of the original INTx archive preserves PC FAIL and Q35's
bounded wire/owner PASS, with aggregate FAIL. The old Q35 EOF request was zero
bytes and cannot establish actual EOF; only the final polling campaigns use
the corrected positive-length probe. This review adds zero guest executions.
