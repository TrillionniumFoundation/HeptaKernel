# Linux atomic32 derived interfaces v1

## Completed native qualification — 2027-01-01

The [derived and conditional native campaign](native-linux-atomic32-extensions-v1.md)
qualifies this exact source against unchanged original Linux C. The retained
derived r2 records contain 15,702 correct HIA returns, 15,702 C returns, two
detected incorrect-control returns, 18 separate expected misalignment
terminations and twelve saved-data rejection controls. Current-source binding
matches all original published inputs. Production adoption remains separate.
The first-build and source-only sections below retain their earlier counts.

## Actual first build

The fixed source `5628cc8de56091fe0b61c2796bb2aa0e024fa4e7` now passes the independent CAS32-provider build through `tools/build_linux_atomic32_derived_v1.py` (`79628eb1952fb4f04bdd37bae8b50e2276663493`). Two HIA compiler invocations with an empty PATH produced byte-identical 3,152-byte objects. Seven build commands completed with exit zero. The linked library has six exports, six DWORD locked CAS sites, six following zero-extension instructions, and no undefined symbols. Both Python optimization-mode checks rejected before output creation.

This build reused the restored, previously qualified CAS32 r2 provider. It copied and revalidated all 1,793 retained provider files and checked the inputs again after linking. It did not bootstrap or qualify a new provider. Original-C comparison, native component execution, and runtime adoption remain pending.

The complete first-build evidence is under `validation/linux-atomic32-derived-first-build-v1/`. Its 16 archive parts reconstruct a 755,072-byte archive with 1,827 files and 88 directories; all bytes and modes were read back. The raw build report is preserved as 1,270,107 original bytes. Actual counts for this increment are 2 HIA compiles, 0 C compiles, 0 native subject calls, and 0 guest executions.

## Historical source-only checkpoint

The following records the source-only state published before the first build.

This is a source-only addition of six ordinary-memory interfaces to the
independent `hepta.hia.program.kcas32.v1` profile. HIA compilation, original-C
comparison, native execution and runtime adoption remain pending.

| Export | Original Linux interface | Arguments | Result on the u64 wire |
| --- | --- | --- | --- |
| f0 | raw_atomic_inc_return | slot | New 32-bit counter, zero extended |
| f1 | raw_atomic_dec_return | slot | New 32-bit counter, zero extended |
| f2 | raw_atomic_fetch_inc | slot | Old 32-bit counter, zero extended |
| f3 | raw_atomic_fetch_dec | slot | Old 32-bit counter, zero extended |
| f4 | raw_atomic_andnot | mask, slot | Zero adapting Linux void |
| f5 | raw_atomic_fetch_andnot | mask, slot | Old 32-bit counter, zero extended |

## Four-byte contract

A slot is a full-width pointer to four owned, live, writable, 4-byte aligned
ordinary coherent RAM bytes. It need not be 8-byte aligned. The adjacent four
bytes are a different object and are outside every primitive's architectural
memory-access extent.

The source uses six `x86.atomic.cmpxchg32` sites and no `cmpxchg64`. It relies
on a separately qualified CAS32 provider for actual DWORD instruction encoding,
zero extension of observed values, and a misalignment trap before access.
Neither that provider nor these six interfaces was executed for this source
snapshot. The finite plan explicitly retains a four-byte page-end object,
adjacent canaries, non-eight-byte alignment, and misalignment observations for
later native qualification.

Increment/decrement desired values and all integer return paths explicitly mask
to `0xffffffff`. The andnot mask first becomes `mask & 0xffffffff`; its
complement is then `low_mask XOR 0xffffffff`. Upper scalar input bits do not
affect the counter. The returned unsigned wire carries the 32-bit two-complement
representation, with its upper 32 bits zero.

For example, increment-return from `0xffffffff` returns zero, while
decrement-return from zero returns `0x00000000ffffffff`. Fetch-increment from
`0xffffffff` returns `0x00000000ffffffff` and stores zero. These are modulo
2^32 results, not 64-bit arithmetic results or sign-extended wire values.

A non-changing locked CAS obtains the initial value; a successful updating CAS
is the linearization point. Failed updates retry using the actual observed
old32 value. The component does not supply a retry bound, fairness, pointer
provenance, allocation-lifetime management, MMIO support or a general LKMM
ordering proof.

## Original Linux source binding

The reference is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:

- `include/linux/atomic/atomic-arch-fallback.h`, Git
  `cdc25f8979f76c60c8e01c8a4696956793d713b2`.
- `arch/x86/include/asm/atomic.h`, Git
  `75743f1dfd4e484926884449b364773fbe5b7064`.

The retained full fallback header already contains both atomic widths. This
component extracts the actual `raw_atomic_*` functions with `int` and
`atomic_t`; it does not rename or adapt `raw_atomic64_*` bodies.

`tests/linux_atomic32_derived_v1/original-functions.inc` preserves twelve
complete original functions: the six interfaces and add_return, sub_return,
fetch_add, fetch_sub, and, and fetch_and dependencies. Each body is bound by
length and SHA-256 in the ABI. Eleven architecture-derived macros must remain
undefined, while five architecture primitive macros must be defined. Explicit
preprocessor errors bind those branch choices for a future C consumer; the
Linux bodies themselves remain byte-identical.

The selected derived branches use add/sub-return with one, fetch-add/sub with
one, and and/fetch-and with the complemented int mask. The future original-C
consumer must use the pinned 32-bit int representation and `-fwrapv`, and
convert returned int values through uint32_t before widening to the u64 wire.
No C preprocessing or C compilation was performed in this checkpoint.

## Source checks and finite plan

The author `--check` matched the 3,182 source bytes. Source consistency and
finite input generation passed, including four author/plan `-O` and `-OO`
rejections before any output generation. The plan contains:

- 3,290 sequential cases covering wraparound, sign-bit boundaries, single-bit
  masks, nonzero high input halves and deterministic random inputs.
- 20 planned concurrent phases: modular unique-return ranges, 32 disjoint
  cleared bits and overlapping clear operations. These phases specify 12,400
  planned returns per implementation side.

Those numbers describe finite input data. Actual HIA compiler invocations,
reference-C compiler invocations, native subject calls and guest executions
were all zero. No native harness or component builder is added in this change.

The first ABI metadata-generation attempt failed with a Python duplicate-key
TypeError before writing an ABI. Its exact source, streams and exit status are
retained. Revision 2 separates the plan-source identity from expanded-plan
identity and passed. The HIA source and original function bodies did not change
in that repair.

At the recorded `80a60cf87953ec993927bb1eada10b6db05ef83d` source baseline,
the 35 unsuffixed `raw_atomic` functions partition into 23 existing core
source entries, these six new derived source entries, and six conditional
entries still absent. This is a source inventory, not native coverage or full
Linux acceptance. Ordering-suffixed variants and other atomic APIs are outside
that count.

Complete source/check evidence is retained under
`validation/linux-atomic32-derived-source-v1-20261231-a10c/`.
The default runtime, existing compiler locks and repository refs were not
modified by the authoring agent.
