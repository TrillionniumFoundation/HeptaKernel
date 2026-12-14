# Native syscall callback observation

This ordinary HIA component publishes the existing callback observations into
two already owned mutable roots. Its source is
[src/disk_init_callback_observe.hepta](../src/disk_init_callback_observe.hepta),
with the exact contract in
[compatibility/disk-init-callback-observe-abi.json](../compatibility/disk-init-callback-observe-abi.json).
It has no imported provider, raw privileged operation or address extraction.

The component records two supplied 64-bit values. It does not validate them as
addresses, dereference them, discover the current RSP or establish their physical
provenance. The actual architectural capture, callback save/alignment prefix,
scalar argument transport and complete callback stack remain separate runtime
obligations.

## Interface and state

The export is:

```text
native_disk_init_callback_observe(runtime: mutbuf, captured_slot: mutbuf,
                                 frame: u64, callback_rsp: u64) -> u64
```

The public ABI uses six machine argument words: two base/length pairs followed
by the two scalar values. The runtime root must be exactly 512 bytes and the
captured-slot root exactly 8 bytes. Both full-width lengths are checked before
any payload read or write. Any other shape returns the full-u64 representation
of -22, preserving both complete roots.

For admitted, disjoint roots the source performs these operations in order:

| Step | Destination | Published value |
| --- | --- | --- |
| 1 | captured_slot[0:8] | Full supplied frame value |
| 2 | runtime[192:200] | Full supplied frame value |
| 3 | runtime[184:192] | Full supplied callback RSP value |
| 4 | runtime[32:40] | Previous callback count plus one, modulo 2^64 |
| 5 | runtime[16:24] | Full-width phase value 12 |

Success returns zero. Repeating the call increments the count again, including
MAX → 0 → 1. The two observations are copied without canonical-address, alignment,
range or nonzero checks. This preserves the source's role as an observation
publisher; runtime binding must establish where the observations came from.

All 480 other runtime bytes remain unchanged: [0,16), [24,32), [40,184) and
[200,512). The complete eight-byte captured slot is written. The implementation's
eight-byte helper uses byte stores, so this contract does not assert an atomic
64-bit publication or concurrent-reader synchronization.

## Native custody

[The component builder](../tests/disk_init_callback_observe_build_support.py)
uses the released ordinary disjoint compiler. It performs two identical native
compiles with an empty PATH, admits the original object through the unchanged
capacity-24 native prelink gate, and binds the complete original text to the
linked and loaded image. The graph contains one object, one ordinary ABI record
and zero external relocations. It adds no privileged metadata profile.

The builder retains the exact source/ABI/compiler input closure, original and
repeated compiler outputs, native-gate inputs and outputs, linked object, native
text bindings, and standalone stack measurement. The host campaign verifies that
report before using the original library and again after all calls. Its changed
source controls retain the public ABI and are compiled twice, linked from sealed
objects, checked for unresolved symbols, and bound by complete native text.
They do not replace the original admitted object.

## Independent host campaign

[The host test](../tests/test_disk_init_callback_observe.py) derives expected
results directly from the two initial byte arrays and supplied scalar values.
It never imports the implementation's word helpers as its oracle.

A fresh random seed is created only after the original component has been
verified. Each case uses independently seeded dirty roots, contrasting prior
observation words, and 32 guard bytes on each side of each allocation.
Both complete roots and all 128 guard bytes are compared after every guarded
call. The exact seeded inventory, all original bytes, all observed bytes,
arguments, allocation geometry and return values are saved and replayed without
additional native calls.

The required original-call campaign is:

| Category | Entries | Expected observation |
| --- | ---: | --- |
| Scalar/counter/phase matrix | 1,152 | 12 frame values × 12 RSP values × 4 counter endpoints × 2 prior phases |
| Single-bit scalar cases | 128 | Each of 64 bits independently exercised in both scalar positions |
| Real boundary replays | 8 | Previous observed output becomes the next input |
| Guarded malformed shapes | 19 | Full-u64 -22 and both roots unchanged |
| PROT_NONE malformed shapes | 19 | Normal refusal before either payload is accessed |
| Deliberate publication faults | 4 | Exact intermediate store prefixes observed |
| **Original coordinator entries** | **1,330** | **1,326 normal returns and 4 deliberate host faults** |

The 1,307 guarded original calls contain 1,288 successful publications and 19
shape refusals. Each compares 520 root bytes plus 128 guard bytes. The protected
shape calls use the same inaccessible pointer for both invalid roots only to
prove absence of payload access; they grant no qualification for aliased valid
roots.

Scalar boundaries include zero, low-byte and low-word endpoints, 2^32−1,
2^32, 2^32+1, 2^63−1, 2^63, MAX−1 and MAX. Counter endpoints are 0, 1, MAX−1 and
MAX. The single-bit cases also exercise every counter bit. Invalid lengths
include zero, adjacent sizes, large 32-bit and 64-bit values, and high-bit values
whose low 32 bits equal the accepted size.

## Observing publication order

Final roots alone cannot distinguish a reordered implementation. Four independent
child-process probes therefore retain shared mappings and make the next store
unavailable in that child. The parent keeps its own mappings readable and checks
every root and guard byte after the expected SIGSEGV.

| Probe | Runtime base relative to a page boundary | Child page restriction | Required completed writes |
| --- | --- | --- | --- |
| runtime frame write | boundary − 192 | Following page inaccessible | Captured slot only |
| runtime RSP write | boundary − 192 | Preceding page read-only | Captured slot, runtime frame |
| runtime count write | boundary − 40 | Preceding page read-only | Captured slot, runtime frame, runtime RSP |
| runtime phase write | boundary − 24 | Preceding page read-only | Captured slot, runtime frame, runtime RSP, wrapped count |

Each blocked eight-byte destination lies wholly on its restricted page. The
counter's read remains permitted in the count-write probe, so that probe
distinguishes publication from simply refusing its input read. These probes do
not claim that inaccessible payloads are admitted runtime inputs, or that the
kernel can recover from such a fault.

Four separately compiled controls exchange each adjacent pair in the required
five-write order. Each control first returns normally on valid guarded roots
with the correct final result. Its associated fault probe then has to reveal a
different intermediate prefix. A compiler rejection, unexpected trap, timeout,
or normal return from a deliberate fault probe fails the campaign.

## Compiled semantic controls

Thirty-two further source variants must compile twice and return normally while
differing from the independent full-root oracle.

| Defect class | Variants |
| --- | ---: |
| Wrong root sizes, OR admission, truncated 64-bit lengths | 5 |
| Wrong captured root or runtime destination | 5 |
| Wrong phase value | 1 |
| Omitted publications | 5 |
| Truncated scalar copies | 3 |
| Swapped scalar sources | 2 |
| Missing or doubled count increment | 2 |
| Missing or reversed counter bytes | 3 |
| Incomplete written words | 2 |
| Wrong success, high-bit success or shape result | 3 |
| Write into preserved runtime tail | 1 |
| **Semantic variants** | **32** |

Every such control is bounded to its actual host allocation, including altered
size-admission cases. The reversed-counter control uses a non-palindromic
full-width count. Unchanged guards are mandatory even when the semantic
difference is expected.

Together the campaign has 36 distinct compiled source variants. Their 36 normal
returns and four order-fault entries are counted separately from the original
1,330 entries: 40 variant entries and 1,370 total native coordinator entries.
The eight expected host faults comprise four original probes and four changed
order probes. They are never reported as normal-return controls.

## Reproduction and retained evidence

With the released ordinary compilers already built:

```sh
python3 -B tests/disk_init_callback_observe_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/disk-init-callback-observe-component
python3 -B tests/test_disk_init_callback_observe.py \
  --native-report build/disk-init-callback-observe-component/report.json \
  --output build/disk-init-callback-observe-host
```

The host output retains seed.bin, the exact case inventory, compressed complete
guarded-call traces, before-call and returned journals, protected-shape attempts,
all eight order-probe before/after snapshots and child results, every controlled
source/object/link output, source/tool receipts and a complete artifact manifest.
Sources, tools, original and changed objects, linked and loaded native text,
compiler stdout/stderr, saved observations and inventories are reread.

The source campaign and counts above are authored requirements, not observed
execution results. A PASS requires the exact component and test to complete.
Host publication does not qualify the architectural SYSCALL entry, actual RSP
provenance, physical root ownership, callback stack capacity, ordinary user
return, IRQ/NMI nesting, scheduling or full Linux behavior. Provider calls,
privileged host execution and guest execution remain zero. Runtime qualification
and full Linux acceptance remain HOLD until their separate gates pass.


## Observed host qualification on 2026-12-14

The authored campaign above completed in [run 49222335324](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49222335324) / [job 151426615113](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49222335324/job/151426615113) on source `649d8f55982a53638dbb16da04a2f6ed121625e2`. All job steps succeeded. The original native build reported one object and 3,055 text bytes; the host and exact CI receipt reported PASS.

The measured inventory is 1,330 original entries: 1,326 normal returns and four existing order-fault observations. Thirty-six compiled source variants produced 36 normal returns and four additional order-fault observations. The complete result is **1,370 native entries, 1,362 normal returns and eight existing deliberate host fault observations**. This includes the 1,152 primary cases, 128 single-bit cases, eight actual returned-root boundary replays, 19 guarded shape refusals and 19 protected malformed-shape refusals. Each guarded original call compared all 520 root bytes and 128 guard bytes.

The unchanged ordinary gate recorded one object, one ABI record, no external relocations and capacity 24. The standalone required stack was 10,864 bytes within 65,536 bytes. This bound does not qualify the actual runtime callback stack. Provider calls and guest executions remained zero; architecture entry, actual RSP provenance, user return, callback stack and runtime qualification remained false.

The complete original log, printed CI receipt, observations, run/job metadata and artifact identity are retained in [validation/callback-observe-20261214](../validation/callback-observe-20261214/README.md). Artifact 16723955171 contains 16428687 bytes and reports SHA-256 `9a281f337a634d892b19abd7aa8223db50499b699d106d63beacd5c7944bb4ef`. The original host report SHA-256 is `98d85e0e7c53f2de954ad14065deaa3b26e192436e610f1b7fefc26dcc68c131`; the native report SHA-256 is `d29f1c137f4ee38003f84b8162bd1dbed03f16236296a702bcf7b9ef738a0d70`. This evidence-only update adds no native execution and preserves full Linux acceptance at HOLD.
