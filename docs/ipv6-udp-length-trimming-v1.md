# IPv6 UDP length trimming

The HIA ingress parser, UDP echo entry and composed Ethernet endpoint now
accept a complete UDP datagram whose wire length is smaller than the carried
IPv6 payload. The UDP wire length controls the pseudo-header, checksum extent,
returned payload view and emitted reply. Bytes after the datagram are ignored.

## Linux behavior and implementation

The pinned Linux implementation, commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, checks `8 <= ulen <= skb->len`
and trims the packet to `ulen` before further UDP processing in
[`__udp6_lib_rcv`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/net/ipv6/udp.c#L1099-L1116).
The previous HIA length-equality condition rejected these Linux-admitted
datagrams. Its documented equality-only profile was narrower than Linux.

The repair changes three production sources:

* `src/ipv6_udp_input.hepta` admits the UDP interval and returns a view of its
  exact payload after validating its exact checksum.
* `src/net_ethernet_udp6.hepta` uses the same interval for direct packets and
  packets with one immediate atomic Fragment header. Its reply excludes the
  optional Fragment header and the ignored IPv6 suffix.
* `src/net_ethernet_endpoint.hepta` contains the identical updated UDP6 body,
  so the composed six-protocol entry executes the repair.

The complete declared IPv6 extent must still fit the captured input. UDP
lengths below eight or beyond the carried transport extent are refused before
checksum or copy loops. Zero wire checksums remain refused. Shape, address,
port, output-capacity, fragment and checksum failures preserve the entire
output. A successful reply writes exactly its reported length.

## Native verification on 2026-12-30

The compiler is the original Core binary with SHA-256
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`.
Ethernet subjects compile twice under an empty PATH and retain matching text
before and after linking. Original parent sources are fixed at HeptaKernel
commit `3606c3188828ced1c3816fccf47fe4856bba27cd`.

| Campaign | Observed result |
| --- | --- |
| IPv6 ingress | 410 accepted and 2,134 refused calls; 12 compiled incorrect variants detected |
| Direct UDP6 echo | 2,969 accepted and 1,863 refused calls; 11 compiled incorrect variants detected |
| Atomic-fragment standalone | 5,476 accepted and 1,695 refused calls |
| Atomic-fragment composed endpoint | The same 7,171 atomic cases plus the complete inherited six-protocol regression |
| Atomic controls | All ten independently compiled fragment/dispatch defects detected |
| Protected memory | Six new unreadable-suffix calls for ingress, six for direct echo and six for each atomic entry; all original 74/82-call guard suites retained |
| Exact parent comparison | 25 input packets executed through both old and repaired native sources: all old entries returned refusal and all repaired entries produced the independent expected result |

The new corpus includes zero-length and odd-length payloads, nonzero trailing
bytes, changes confined to that suffix, short captures, exact and short reply
buffers, incorrect checksums based on the IPv6 length, and a checksum-valid
seven-byte transport. The latter tests the minimum independently of checksum
rejection. Protected-page calls put an inaccessible page immediately after
the UDP datagram while retaining a larger declared IPv6 extent. They verify
that neither checksum validation nor output copying reads the ignored suffix.

The actual Linux raw-socket probe returned `EPERM` on the execution host and
is recorded as blocked. The initial repair batch contains native execution;
new device executions receive separate records. Existing 2026-12-06 and
2026-12-07 device results retain their original source attribution. Full Linux
kernel acceptance remains `HOLD`.

The reports, parent comparisons, source snapshots and native objects are in
[`validation/ipv6-udp-length-trimming-v1-20261230`](../validation/ipv6-udp-length-trimming-v1-20261230/README.md).

## Reproduction

```sh
python3 -I -S -B tests/test_ipv6_udp_input.py --compiler /qualified/core/native-compiler-rebuilt-2
python3 -I -S -B tests/test_net_udp6.py \
  --core-compiler /qualified/core/native-compiler-rebuilt-2 --output /fresh/udp6
python3 -I -S -B tests/test_net_udp6_atomic.py \
  --core-compiler /qualified/core/native-compiler-rebuilt-2 --output /fresh/udp6-atomic
```

The existing device branches take `--compiler-dir` and `--qemu`. Their generated
traffic includes direct and atomic requests with nonzero IPv6 trailing bytes.

## Persistent TCP6 aggregate propagation, 2027-01-01

The seven-protocol persistent endpoint embeds the stateless UDP6 implementation.
Its copy still enforced the old transport-length equality, causing the TCP6 INTx
and PIT/e1000 workflows to stop at the complete-source inheritance assertion.
The correction in `4913270ea5920235eab1b3392fc939f3e91b2b89` propagates the exact
UDP6 body into `src/net_ethernet_tcp6_endpoint.hepta`. It preserves the TCP6
connection-owner implementation and all six other stateless source inverses.
The shared direct and atomic corpus now includes trailing IPv6 payload bytes.

`tests/test_net_tcp6_udp6_trim_v1.py` adds an independent native regression across
all five persistent TCP6 phases, both direct and atomic IPv6 forms, five payload
sizes and three suffix sizes. Each input has four variants: admitted suffix,
changed ignored suffix, incorrect checksum, and an undersized output buffer.
The exact predecessor source is pinned to commit
`faad857ef7a52ddbcae842ae41f18c9ed07825ac` and its complete SHA-256 is checked.

| Fresh R3 observation | Result |
| --- | --- |
| Current native calls | 600: 300 expected replies and 300 expected refusals |
| Exact predecessor native calls | 150 valid suffix inputs, all refused |
| Complete 640-byte TCP owner comparisons | 750, totaling 480,000 bytes |
| Ordinary Core compilation | Two identical objects per source, four invocations |
| Saved-reader negative controls | Owner's last byte, inflated count and forged predecessor origin all rejected |

The native calls use allocated input, output and owner buffers with byte
sentinels. They send no network traffic and execute no guest. These results do
not add protected-memory or e1000 execution credit. The saved reader checks
the complete recorded source, ELF, command and observation bindings, replays
the Python byte oracle, and launches no compiler, external tool or native code.

The first local R1/R2 observation files were lost in an executor reset. R3 is a
new execution with its own original records. Its full evidence archive includes
the compiler and tool executable files, all nine inherited HIA sources, all 41
frozen repository inputs and the complete cases. The Python standard library
and dynamically loaded runtime libraries are not included.

The source-level failures were GitHub Actions jobs `164829106675` and
`164829106988`. The TCP6 workflow now runs the explicit suffix regression and
its saved reader after the existing native and e1000 checks. CI results remain
attributed to their own runs.

See [`validation/tcp6-udp6-trim-v1-20270101`](../validation/tcp6-udp6-trim-v1-20270101/README.md)
for the R3 archive and independent saved-reader result.
