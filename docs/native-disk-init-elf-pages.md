# Native coordination of the five init pages

`src/disk_init_elf_pages.hepta` moves the fixed init program's page selection,
planning order, envelope preparation, destination selection and fill sequencing
into native HIA. Its public `native_disk_init_elf_pages` entry uses the locked
disjoint-view compiler. The existing `native_disk_exec_plan` body remains in
the same object, with only its public definition renamed from the original
`src/elf64_page_plan.hepta`. All its admission predicates and output logic are
retained. The existing `native_disk_exec_fill` object remains unchanged.

The combined object replaces the existing plan slot in the ordinary runtime
graph. It adds one export and one import without adding an object: the graph
contains 32 objects, 70 ABI records and 46 external relocations. All five
external calls target the original fill provider; the plan calls are internal
to the replacement object. The gate32 capacity and its implementation stay
unchanged. No host helper produces the program pages or their plan records.

This owner runs after complete ELF admission and the fixed-layout policy, and
before any user instruction executes. It retains the original one-code-page,
four-data-page placement policy. It does not implement arbitrary executable
layouts, dynamic linking, live process replacement or Linux `execve`.
Whole-Linux acceptance remains **HOLD**.

## Roots and preserved ownership

The caller supplies three resident, stable, mutually disjoint roots:

| Root | Size | Meaning |
| --- | --- | --- |
| `envelope:mutbuf` | 216–65,576 bytes | Forty bytes of private plan scratch followed by the actual 176–65,536-byte ELF file |
| `pages:mutbuf` | Exactly 20,480 bytes | Contiguous code backing followed by four data pages |
| `work:mutbuf` | Exactly 488 bytes | Initially zero private coordination state |

Only the first 40 envelope bytes are writable by this operation. The entire
ELF payload remains unchanged. The numerical addresses and page-table
ownership remain the caller's responsibility: the pages root must denote the
actual five physical backings already admitted by the boot-memory and paging
owners. A native byte-buffer argument cannot authenticate that physical
provenance. Final image and guest bindings check the actual allocation.

The owner selects program-header/page pairs `(0,0)`, `(1,0)`, `(1,1)`, `(1,2)`
and `(1,3)`. It creates all selectors itself and calls the unchanged plan
provider in that order. All five plans must succeed before the first program
page is modified. It then copies each plan into the envelope prefix and calls
the unchanged fill provider with one exact 4 KiB destination and one exact
16-byte receipt. Every derived same-root mutable pair uses literal disjoint
intervals accepted by the compiler. Each loan ends before parent access
resumes. No mutable borrowed interval crosses a control-flow edge.

On success, every code/data byte has been set from the independent ELF
file/BSS contract; the envelope prefix contains the final data-page plan.
The operation does not clear or build the separate initial user stack.

## Coordination record

The work root has no hidden storage or unused padding:

| Offset | Bytes | Contents |
| --- | --- | --- |
| 0 | 80 | Five `(program_header_index, page_index)` selector pairs |
| 80 | 200 | Five complete page plans |
| 280 | 40 | Five raw planning results, one `u64` per call |
| 320 | 80 | Five complete fill receipts |
| 400 | 40 | Five raw filling results, one `u64` per call |
| 440 | 48 | Six-word summary |

The six little-endian summary words are version, phase, index, plan-call
count, fill-call count and final status. Version is 1. Phase 1 means planning,
phase 2 means filling and phase 3 means completion. During a provider refusal,
index identifies the attempted page in `0..4`. Success publishes exactly
`[1, 3, 5, 5, 5, 0]`. Counts describe this owner's completed native calls; they
do not turn a host test into a hardware or guest execution result.

The architecture caller can copy the summary's counts and index into its
diagnostic state after the single coordinator call. Page selection, plan
copying and page filling need no assembly loop or assembly destination array.

## Refusal semantics

| Result | Meaning | Publication boundary |
| --- | --- | --- |
| 0 | All five plans and fills completed | All program pages and receipts published |
| 1–7 | Original planning-provider refusal | Earlier plan records may be present; every program page and the envelope remain unchanged |
| 16 plus the raw fill result | Filling-provider refusal | Earlier fills remain published; current provider follows its existing refusal contract |
| 64 | Invalid root shape | Every root unchanged |
| 65 | Any work byte was nonzero | Every root unchanged |

Shape validation precedes the zero-work check. The complete zero-work check
precedes selector or summary publication. Reusing successful or partial work
therefore returns 65, including when only an otherwise unused receipt byte is
nonzero. A caller must use a fresh private work allocation for another load.

Provider refusals are deliberately recorded as partial publication. This is
an exclusive, pre-user-execution bootstrap operation, without an atomic
whole-load rollback guarantee. The architecture caller stops on failure and
must not expose partially filled pages to a running process. Faultable memory,
concurrent modification, cancellation, cleanup and process replacement remain
outside this contract.

## Reproduction and evidence

The independent host suite compares the complete envelope, all 20,480 program
bytes and the complete 488-byte work root after every call. Its ELF planning
oracle parses the ELF fields independently, and its page-fill oracle projects
each virtual byte into file data or BSS. Tests cover file/BSS boundaries on all
four data pages, zero-length file data, maximum envelopes, valid randomized
ELFs, every header byte, every nonzero work-byte position, exact shape failures,
late planning refusals and replay. Five separately compiled fill controls each
refuse one selected page and establish the exact partial-publication boundary.

Additional calls execute with the ELF payload protected read-only and with
read-only roots on prepublication refusals. The retained public plan export
is checked separately against its unchanged independent oracle. Native source
and complete loaded text are reread. Complete before/after root bytes are
retained once per content digest, with per-call references; the final readback
decompresses and verifies every retained root.

To qualify the actual ordinary graph from a built runtime:

```sh
python3 -B tests/test_disk_init_elf_pages.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-elf-pages-host
```

For a separately identified development graph:

```sh
python3 -B tests/test_disk_init_elf_pages.py \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output build/disk-init-elf-pages-development
```

Both modes require a fresh output directory. The development mode admits two
native objects using unchanged gate24 and explicitly reports
`actual_runtime_graph: false`. The runtime mode verifies the source-bound
kernel build and executes its actual admitted shared graph. Neither mode
claims guest execution: the PC/Q35 disk-init runtime and process campaigns
separately inspect actual page contents, native receipts and CPL3 execution.

## Retained 44-object integration checkpoint

The actual runtime graph at this checkpoint passed 831 coordinator calls, including 199
successful loads and 632 refusals, plus four protected-root calls and eighteen
calls of the retained public plan export. Five compiled fill controls verify
the partial-publication boundary at every page position. The complete root
comparisons cover 22,867,210 bytes.

The same 44-object image passed thirty PC/Q35 boots over writable and read-only
media and terminal process workloads. Fourteen successful program loads each
execute the native coordinator, retain its exact 488-byte final work root and
reach the disk program; sixteen earlier refusals retain zero coordinator state.
Guest comparisons include actual code/data/BSS bytes and the unchanged ELF
payload. Native-reported plan/fill counts are not described as separate
hardware observations of internal calls. See the
[complete evidence capsule](../validation/native-disk-init-boot-owners-20261211/README.md).
The current [runtime composition](disk-init-runtime.md#build-and-executable-identity)
also has [native context publication](native-disk-init-user-context.md) and
[native descriptor activation](native-disk-init-activation.md), with separate
qualification for its 47-object image.
