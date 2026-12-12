# Ordinary user-copy planning for the default process layout

This component constructs a bounded copy plan over caller-owned byte views. It
recognizes the six initial process frames and the current 64-slot anonymous
window, authenticates their declared ownership and permissions, and describes
the largest permitted prefix of an admitted transfer of at most 4096 bytes.
The result contains at most two page segments; their physical frames need not
be adjacent.

The standalone component is compiled and admitted by the existing ordinary
native linker gate. Independent finite host qualification **passed with 834
native entries** over ordinary byte arrays. The default runtime has not adopted
this planner or a new copying primitive. The campaign copied zero user bytes
and performed no privileged or guest execution. Full Linux acceptance remains
**HOLD**.

## Components and ordinary contract

| File | Responsibility |
| --- | --- |
| `src/disk_init_usercopy_plan.hepta` | Request and snapshot admission, maximal permitted prefix, complete plan publication |
| `compatibility/disk-init-usercopy-plan-abi.json` | Exact byte layouts, policy, source identities, retained-function lineage, finite scope |
| `tools/author_disk_init_usercopy_plan.py` | Reproducible HIA text and ABI authoring; no machine-code emission |
| `tests/disk_init_usercopy_plan_build_support.py` | Locked compilation, closed native gate, sealed link, source and complete text readback |
| `src/disk_init_anon_ownership.hepta` | Unchanged ordinary ownership guard for original pool, initial claim, and live metadata/book |

The public entry is:

```text
native_disk_init_usercopy_plan(
    request: readbuf,
    owners: readbuf,
    plan: mutbuf
) -> u64
effects(read, write, trap)
```

The roots have exact extents **64 / 65600 / 192 bytes**. The ordinary borrowed-view
ABI expands them into six scalar register words: three pointer/length pairs.
The planner uses the unchanged `hepta.hia.program.disjoint.v1` profile. Its sole
external import is
`native_disk_init_anon_ownership(readbuf,readbuf,readbuf)->u64`, with
`effects(read,trap)`.

The closed graph has two objects, three `.hia.abi` contract-1 records, and one
external rel32 call. The existing native gate's capacity remains 24. No compiler
profile, lock, privileged import, or proof rule is changed.

Twelve full helper bodies are retained byte for byte from the published paging
and anonymous coordinator sources. They cover immutable configuration,
publication history, the active table, the original paging request and claim,
and bounded byte reads/writes. The authoring contract records the complete
original source identities, individual function identities, and published base
commit `8ea465dc4834a4c7f392eb6ed07c77f8955045bb`. All eighteen resulting
functions are compiled by the released native compiler.

## Request and plan

Every field is a little-endian u64. The caller supplies a count already admitted
by its VFS preflight; this component checks that it lies in 0..4096.

| Request offset | Field |
| --- | --- |
| 0 | Magic `HKUCQ001` |
| 8 | Version 1 |
| 16 | Direction: 0 from user, 1 to user |
| 24 | Original user virtual address |
| 32 | Admitted byte count, 0..4096 |
| 40, 48, 56 | Zero reserved words |

The plan has a 64-byte header followed by two 64-byte records.

| Plan header offset | Field |
| --- | --- |
| 0 | Magic `HKUCP001` |
| 8 | Version 1 |
| 16 | Direction |
| 24 | Original user virtual address |
| 32 | Admitted count |
| 40 | Permitted prefix length |
| 48 | Segment count, 0..2 |
| 56 | Current VM generation |

Records start at offsets 64 and 128. Each contains, in order:

1. Virtual page base.
2. Physical page base.
3. Offset within that page.
4. Segment byte count.
5. Offset within the eventual staging view.
6. Owner kind: 0 initial claim, 1 anonymous book.
7. Owner index: immutable claim index or anonymous slot 0..63.
8. Canonical expected PTE, with A/D bits `0x60` cleared.

All segments are positive, ordered, and contiguous in virtual address and
staging offset. Their lengths sum to the permitted prefix. An unused record is
entirely zero. For example, an admitted 4096-byte transfer starting at a permitted
page's offset 4095 may produce lengths 1 and 4095. Each record names its own
physical owner.

On success the planner replaces all 192 bytes and writes the magic last. Every
encoded refusal preserves all 192 prior bytes exactly. Both readonly roots are
always unchanged. Publication requires an exclusive stable snapshot; the
magic-last convention is not a concurrent publication protocol.

## Snapshot and mapping policy

The owner prefix is the first 65,600 bytes of the current composite layout:

| Relative range | Contents |
| --- | --- |
| 0..40960 | VM configuration, publication, official metadata/book, private scratch, and both anonymous page tables |
| 40960..53248 | Original 12,288-byte PMM initialization work |
| 53248..53312 | Original 64-byte paging header |
| 53312..65600 | Original 12,288-byte six-frame claim work |

The unchanged ownership guard receives readonly subviews of the original pool,
the original claim, and the live 4,640-byte metadata/book pair. The retained
configuration and state functions validate generation, active-table parity,
free/live counts, and publication history, including committed partial
`mprotect` results.

Additional relative-layout checks require the declared pool root to equal the
context base plus 40960 and the declared claim root to equal the context base
plus 53312. The entire prefix must fit the declared image and be disjoint from
the initial paging slab and legacy copy pair. The original 320-byte paging
request validator checks the header plus adjacent six-frame receipt; its
kernel bounds and pml4 must agree with VM configuration.

The initial envelope is `[0x40000000,0x40008000)`:

| Virtual page | Claim index | Copy permission |
| --- | --- | --- |
| `0x40000000` | 1, code | From user |
| `0x40001000` | Hole | No bytes |
| `0x40002000` | 0, stack | Both directions |
| `0x40003000` | Hole | No bytes |
| `0x40004000`..`0x40007000` | 2..5, data0..data3 | Both directions |

The code PTE is derived as `PA | 5`; the stack/data PTEs are
`PA | (1 << 63) | 7`. These are expectations from the immutable initial mapping
contract. The planner does not read the processor's initial page tables.

Anonymous pages occupy `[0x40200000,0x40240000)`. The planner validates all 512
entries of the selected active table against the authenticated 64-slot book.
Owned entries require exact PFN, U and NX bits with P/RW pairs 0, 1 or 3. A/D
history is allowed and omitted from the plan's expected PTE. Unowned entries
and the remaining 448 entries must be exact zero. The inactive table and private
scratch are uninterpreted and unchanged.

Copying from user requires a present page; copying to user additionally
requires RW. A NONE page remains physically owned but contributes no permitted
bytes. The planner performs no physical read, write, allocation, release,
page-table store, or CPU-state access.

## Refusal and prefix rules

Results use full-width two's-complement u64 encoding:

| Result | Meaning |
| --- | --- |
| 0 | A complete plan was published, including a possible zero prefix |
| -22 | Wrong root extent or request magic, version, direction, count, or reserved field |
| -5 | Configuration, paging/claim, pool/live ownership, publication, or active-table mismatch |
| -14 | Positive-count address has invalid numeric range or starts outside both admitted windows |

Admission order is part of the contract:

1. Validate exact root lengths and the request fields.
2. Validate the complete ordinary owner/configuration/state/active-table
   snapshot described above.
3. If count is zero, publish an empty plan with the supplied address and current
   generation. No user-address arithmetic or window check occurs.
4. For a positive count, require lower-canonical, nonoverflowing arithmetic and
   a starting address in either admitted window. The numeric upper limit is
   `0x7ffffffff000`.
5. Compute the largest permitted prefix and publish it.

A positive request beginning in one of the initial envelope's holes, an
unowned anonymous slot, a NONE page, or a permission-denied page succeeds with
zero prefix and no segments. If the first page is allowed and a later page is
unavailable, denied, or outside the window, the plan retains the first permitted
prefix. A positive request beginning outside both windows returns `-14`.

Consequently, zero length does not waive malformed request or invalid owner
admission. A zero-length request with valid owners accepts even a noncanonical
address and preserves that supplied address in the empty plan. A rejected
request never partly publishes output.

## Current finite evidence

The canonical local component build is:

```text
/dev/shm/heptakernel-f6856c2d6dc6/usercopy-plan-native-r3/report.json
SHA256 53df22997f316e3607a8b7a0581b71c648335bb930e095775200a710f4032e18
```

It binds 50 source inputs, the released core/views/disjoint compilers, both
identical planner compilation outputs, the unchanged ownership object, the
ordinary native gate's complete input/output/workspace, and every relocated
native text byte. The sealed shared-library check also verifies its loaded
text before exposing the entry to a later host harness.

| Artifact | Identity |
| --- | --- |
| Planner source, 73,856 bytes | `0e3441288fd82123321c389905b16f0093a2189591307ee195387c75d7c0d9c6` |
| Planner object, 49,984 text bytes | `84860e622b0620b9d115d635e2a71a0a541c236a404efa4252be363e43e11dff` |
| Unchanged ownership object | `481c89ebaa45a113911250d4bb5ff00d420bae5f213803cb963b89183237a63b` |
| Native graph | 2 objects / 3 records / 1 rel32 / capacity 24 / status 0 |
| Planner entries in this build | 0 |
| Physical-copy entries / guest boots in this build | 0 / 0 |

Two earlier draft compiler refusals remain recorded. The first draft omitted
the required `trap` effect on a checked-shift helper. The next draft inserted
inter-function blank lines rejected by the existing native parser. The final
source declares that effect and joins exact retained function bodies without
the extra blank lines. No compiler or gate change was made to admit either
draft.

### Independent host results: PASS

The finite ordinary host campaign in `tests/test_disk_init_usercopy_plan.py`
passed against the exact closed native graph above. Its final report is:

```text
/dev/shm/heptakernel-f6856c2d6dc6/usercopy-plan-host-r2/report.json
SHA256 81b168bba5d83982407a7ad6a2b845ab1a77c5e7fec07a9fcccc20a9f7059158
```

The [tracked qualification receipt](../validation/native-disk-init-usercopy-plan-20261212.json)
records this increment. Expected ownership and output bytes come from authored
ordinary-array fixtures and an independent interval oracle. The oracle's
interval algorithm differs from the planner's page-selection logic; expected
physical ownership is not taken from returned native plan addresses.

| Final r2 observation | Count |
| --- | ---: |
| Actual native planner entries | 834 |
| Success | 629 |
| EFAULT (`-14`) | 25 |
| EINVAL (`-22`) | 34 |
| EIO (`-5`) | 146 |
| Refusals with complete output preservation | 205 |
| Complete positive prefixes | 316 |
| Partial positive prefixes | 108 |
| Positive-count zero prefixes | 160 |
| Zero-count successes | 45 |
| Two-segment successes | 250 |
| Published segment / cleared-A/D checks | 674 |
| Complete logical-root bytes compared | 54,792,195 |
| Canary bytes compared separately | 160,128 |

The cases exercise both directions, initial page roles and holes, noncontiguous
cross-page owners, anonymous NONE/RO/RW permissions with authored A/D history,
active-table parity, prefixes at holes and window ends, zero-length address
policy, malformed request/state refusal, and complete readonly/output/canary
preservation. Ordinary mmap/mprotect/munmap snapshot fixtures supply ownership
states. Every reported refusal preserves the complete output, and all readonly
inputs and canaries are retained. The campaign rereads sources, compilers,
objects, saved roots and the complete loaded native text. Calls to the internal
ownership provider are not individually instrumented.

The first host attempt, r1, stopped because the test expected a valid pool
record-count change from 16 to 17 to be refused. It halted after 660 native
entries, before invoking that disputed case. The corrected test separately
checks count 0 refusal and count 17 acceptance. A pure reference preview then
covered 834 cases with zero native entries, followed by the complete r2 run.
The earlier 660 entries and reference-preview cases are not added to the final
834 native entries.

This is finite qualification over ordinary host-owned arrays. The campaign
copies **zero user bytes** and executes **zero syscalls, guest boots, privileged
entries, or CR3/TLB operations**; it changes no live page tables. Authored A/D
bits are fixture history, not hardware observations. A separate source audit,
source-level concurrent-publication proof, and fault-safety proof are not
claimed. Runtime integration and physical copying remain unqualified, and
full Linux acceptance remains **HOLD**.

## Reproduce

```sh
python3 -B tools/author_disk_init_usercopy_plan.py --check
python3 -B tests/disk_init_usercopy_plan_build_support.py \
  --core-compiler "$HEPTA_CORE_COMPILER" \
  --views-compiler-dir "$HEPTA_LINK_VIEWS_COMPILER_DIR" \
  --disjoint-compiler-dir "$HEPTA_LINK_DISJOINT_COMPILER_DIR" \
  --output /tmp/heptakernel-usercopy-plan-fresh
```

The output directory must be new. An optional `--ownership-report` reuses an
existing ownership build only after its complete source/compiler/native
binding is reverified. The helper APIs are `build(output, args,
base_ownership=None)`, `verify(built)`, `binding()`, and `source_paths()`.

Caller-owned accessible, nonaliasing view storage and an exclusive stable
snapshot are prerequisites. Numeric declared-root checks do not prove actual
host pointer or hardware page-table identity. A later transport must separately
validate actual residency, current permissions and generation before moving
bytes. Arbitrary process-buffer copying, VFS integration, SMP, concurrent
mapping changes, and a new privileged caller profile remain outside this
ordinary component's qualification.
