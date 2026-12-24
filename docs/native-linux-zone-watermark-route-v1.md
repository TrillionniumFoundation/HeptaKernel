# Native Linux original allocator watermark metadata route

The pinned Linux get_page_from_freelist caller checks the high watermark
unless already marked below-high, sets that local decision if the high
check fails, then checks the selected watermark. Its next branch after
a failed selected check performs cond_accept_memory and may grow/reclaim
or try allocation. The [exact source slice](../compatibility/native-linux-zone-watermark-route-v1-source-lock.json)
stops before any such effects. The original zone watermark accessors and
the source snippet are reconstructed from exact full pinned Linux blobs.
The C harness executes this actual original control-flow fragment using
both the actual original C predicate and the already qualified compact v3
HIA predicate as callbacks; local below-high state is just metadata.
The HIA implementation has no live zone flag writes or effects.

The [three-root typed ABI](../compatibility/native-linux-zone-watermark-route-v1-abi.json)
has 56-byte control and two independent stable 272-byte immutable snapshots
which must be byte-identical except for their mark word. Mode, selected
base+boost, high base+boost, minimum unboosted mark and exact control
shape are validated before route selection. The result encodes the
original "would try this zone" or "would enter further effect path" label,
a local below-high suggestion, and the evaluated predicate call count.
UINT64_MAX is a distinct adapter refusal, not original allocation failure.

The runner tests/linux_zone_watermark_route_v1_run.py requires original
qualified Core and disjoint compilers and the three complete pinned
upstream files using a fresh external output directory. The actual
unchanged native gate24 accepts two sealed native objects, three ABI
records and three actual relocations, including a legal readbuf→u64
import to the exact existing compact v3 provider, with immutable admitted
link inputs and original relocated text binding. No unregistered provider,
invented ABI or physical effect is needed.

[Actual receipt](evidence/linux-zone-watermark-route-v1-actual.json):
32,398 native route calls, 32,258 valid actual original C consumer calls
and 32,258 actual C consumer calls using the native predicate, all compared
to the independent route model, plus 140 separate adapter refusals and
eight actual protected read-only triple-root cases. All five route
outcomes occur. Both high-pass short circuit and prior below-high skip
are checked including unused out-of-range predicate branches. Every
original input and reply path is independently verified.

Original native gate24 controls: missing provider code10, duplicate
provider code9, actually compiled wrong result type code8, preserving
the entire 256-byte output canary on refusal. Four actual route HIA
mutants and a semantically wrong but legally typed HIA predicate mutant
all pass type admission as appropriate and are detected by independent
route behavior; typing does not replace semantic validation.

The actual strict linked-graph synchronous stack is 5,400 bytes,
conservative three-context plus 4KiB 20,320 >16KiB. Kernel deployment
and actual interrupt/caller qualification remain HOLD. No cond_accept_memory,
deferred growth, reclaim, rmqueue, physical allocation/publication,
live flags or TLB operation is executed. Default/production is unchanged;
full Linux acceptance remains HOLD.
