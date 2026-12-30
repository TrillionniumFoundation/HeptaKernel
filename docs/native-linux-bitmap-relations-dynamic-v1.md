# Native qualification of dynamic readonly Linux bitmap relations

This additive component implements four dynamic LE64 Linux bitmap predicates: equality, intersection, subset and OR equality. Its HIA source, original-C bridge, native transport, saved verification and dedicated CI are independently bound. Source/model/preflight results are not native qualification. Native claims require completed build, campaign and audited replay reports from unchanged inputs. Default runtime adoption and full Linux acceptance remain **HOLD**.

## Scalar contract and complete admission

Each input is a single captured readonly pool. Left begins at its captured view start; right and, for OR equality, third are full-width byte offsets in the same pool. The normalized count is `raw_nbits & 0xffffffff`. There is no capture-length or count policy cap. For nonzero count, `required = 8 * ceil(nbits / 64)` uses promoted 64-bit arithmetic and can reach 536,870,912 bytes. Every used complete-word extent is admitted before the first byte load. Each offset is compared with the pool length before subtracting it to check the remaining extent.

| Operation | Relation over exactly the first `nbits` bits | Zero-count result |
|---|---|---:|
| `equal` | left equals right | 1 |
| `intersects` | left AND right is nonzero | 0 |
| `subset` | left AND NOT right is zero | 1 |
| `or_equal` | left OR right equals third | 1 |

Normalized zero returns the indicated result before checking offsets or reading memory. HIA therefore ignores arbitrary offsets and captured extents on that path. Metadata refusal returns the unsigned 64-bit representation of `-EINVAL` (`18446744073709551594`). No call may change any byte of the captured pool, its unused areas, padding or canaries; the native verifier requires the entire before/after allocation descriptions and bytes to remain identical.

Binary predicates ignore the catalog's unused `third_offset` field. They neither construct a third pointer nor pass an extra FFI argument. The ternary predicate checks and uses it. Native and saved observations bind every field of the complete case plan even when a field does not affect a particular public ABI.

The implementation processes complete logical bytes and a final masked partial byte, with early logical witnesses. Equality and OR equality can compare masked byte differences modulo `2^r`; subset uses the difference between a byte and its contained intersection. Independent tests check this arithmetic against a separate bit/word model. Padding bits outside `nbits` never affect the result. The contract does not claim the same instruction-level load order as original C.

## Public HIA and original-C arguments

The original compiler's six-register-word public limit is checked before compiler dispatch and remains unchanged:

| HIA export | Logical parameter kinds | Actual physical arguments |
|---|---|---|
| `native_linux_bitmap_equal64_dynamic_v1` | `[6, 1, 1]` | pool pointer, pool length, raw count, right offset |
| `native_linux_bitmap_intersects64_dynamic_v1` | `[6, 1, 1]` | pool pointer, pool length, raw count, right offset |
| `native_linux_bitmap_subset64_dynamic_v1` | `[6, 1, 1]` | pool pointer, pool length, raw count, right offset |
| `native_linux_bitmap_or_equal64_dynamic_v1` | `[6, 1, 1, 1]` | pool pointer, pool length, raw count, right offset, third offset |

Kind 6 is a readonly view and consumes two physical words. The HIA functions have read/trap effects and return a single unsigned 64-bit word. They expose no mutable or returned view.

Original-C wrappers `oracle_bitmap_equal`, `oracle_bitmap_intersects` and `oracle_bitmap_subset` receive two `const unsigned long *` pointers plus unsigned 32-bit count. `oracle_bitmap_or_equal` receives three such pointers plus count. All four return actual C bool8. The bridge uses `ctypes.c_bool`, retains Python `True`/`False`, verifies their exact type, and then compares them with HIA integer 0/1. Python integer `1` is not accepted as saved C `True`; neither integer zero nor `None` is accepted as a C boolean. HIA's unsigned integer result is separately type checked.

The single pool is projected as a whole to align its effective left pointer for original C. Every *used* offset must be inside the captured pool and divisible by eight, including zero-count C calls. Right/third C pointers are constructed only after this eligibility check. A nonprojectable C side records `called=False`, `argv=None`, `value=None`, complete unchanged owners and no FFI events. HIA zero-count semantics remain broader. Unused third offsets never affect binary C eligibility.

For admitted C calls, each observed pointer difference from left must equal its corresponding full original offset. Exact aliases, partial aliases and separated slices remain in one real allocation. Separate copied left/right/third buffers cannot satisfy the transport. HIA and C each have one complete owner, and those two physical spans, including inaccessible guard pages, must be disjoint.

## Readonly memory and retained lifetimes

Ordinary allocations retain every physical prefix byte, logical byte, alignment byte and suffix canary. Protected allocations place the pool's complete physical end beside a `PROT_NONE` guard and make its accessible mapping readonly. The C alignment projection may add up to seven observed bytes. Guard coverage is recorded separately for each used view's required end; a right or third end can reach the guard while an earlier left end remains inside the owner.

All raw-pointer cases use a null pool pointer only for metadata refusal or normalized-zero no-access behavior. No raw case calls original C. Synthetic huge lengths are not described as resident arrays. Both four-word and five-word raw signatures are observed, including full count/offset carriers and operation-specific empty truth values.

The 14-call retained sequence keeps the actual allocation generation and address fixed across operation changes, extent refusals, normalized zero, wide carriers and exact/partial aliases. Five caller byte assignments occur across 13 transitions. Every saved previous-after → caller-update → next-before state must match on both sides, including C-skipped calls and updates to bytes beyond a smaller captured view. Target readonly state remains unchanged throughout; only explicitly recorded caller updates may alter the owner.

## Locked original reference and planned catalog

The dedicated source lock pins Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 38 complete original files, 19 unchanged selected regions totaling 4,166 bytes, and nine unchanged function definitions. The exact original generic scalar `memcmp` is retained as an inline dependency; runtime-count equality dispatches to `__bitmap_equal` because the constant-count condition is false in this profile. No model replaces an original function body. The reference helper's separate source closure contains 89 inputs and an explicit checked little-endian LP64/unsigned-int32/bool8 bridge.

The campaign builds its own fresh original-C pair. Both full libraries must be byte-identical, have precisely the four declared exports, no unresolved symbols and no `DT_NEEDED`, with exact expected dependency sets. The controlled compiler environment, GCC/assembler/linker identities, commands, output streams, complete original source inputs and unchanged selected regions are retained. The preliminary reference build and its file-only verification are labeled separately and do not stand in for the final campaign pair.

The native plan is derived from the frozen catalog:

| Group | Planned HIA calls |
|---|---:|
| Ordinary isolated cases | 5,704 |
| Allocated protected cases | 503 |
| Raw metadata/no-access cases | 1,482 |
| Retained-lifetime calls | 14 |
| Actual wrong-module witnesses | 8 |
| Total | 7,711 |

The legal original-C plan is 4,163 calls in the ordinary process and 134 in the protected process, totaling 4,297. These are planned counts until terminal reports confirm every entry and return. The plan covers counts 0–258, whole-word shortages, high carriers, all byte phases for selected cases, exact/partial aliases and separated slices, ignored third offsets on binary operations, independent third-offset failures, former caps, padding truth tables, and the maximum unsigned-32 interval.

Eight positive cases use real 1 MiB input slices, two per predicate, with full captured bytes retained. The protected plan includes all final 63 unsigned-32 counts with empty captured owners, which must refuse. No full-size array is claimed for synthetic maximum-length metadata.

Independent model tests exercise three complete byte-pair domains, four-bit triples, the partial-byte subtraction congruence, all catalog states, retained updates, literal wrong outcomes, pointer eligibility and two real Python hash-seed children. These remain model-only observations; they are not added to native call totals.

## Original-tool build and distinguishing controls

The correct module and eight changed modules each receive two original subject compilations, one original compiled prelink gate, complete ELF validation and a full stack proof for all four exports. A successful campaign has nine modules, 27 attempted/completed compiler processes, nine gate calls and 36 export proofs. Public ABI and 65,536-byte stack policies remain unchanged. An execution audit independently journals the exact original compiler executable/argv and current variant before dispatch; attempted processes remain distinct from completed-module counts on any failure.

Actual changed subjects are `legacy-capture-cap`, `legacy-count-cap`, `right-offset-low32`, `third-offset-low32`, `unmasked-tail`, `subset-reversed`, `or-equal-uses-and` and `inverted-intersects`. Each has a safe distinguishing witness and must pass the original structural gates before execution. HIA wrong expectations follow that exact modified source; original C always follows the unmodified original and correct model eligibility.

The saved verifier rejects 48 ordinary and eight raw changed-observation controls. They cover scalar/boolean values and exact types; left, right, third, unused and padding bytes; complete physical canaries; pointer deltas and alias geometry; full count/right/third carriers; wrong binary/ternary argument counts; C skip markers; refusal writes; overlapping HIA/C owners; loaded text; retained address/caller/tail state; and exact typed FFI events. Canonical JSON checks distinguish a changed boolean from its numerically equal integer. These controls never run a target.

Every actual call has a flushed attempt event before FFI entry and a return event afterward. Both complete backing allocations and sealed full-library/text identities are checked around each call. Per-operation truth values, alias cases, C eligibility/projections, no-access cases and 1 MiB observations are counted from the retained records, not inferred from plans.

## Audited saved replay and CI

Replay admits only the trusted fixed static decoder over each complete immutable HIA text section. Nine modules checked at top level and in both parts require exactly 27 decoder subprocesses. Successful replay requires zero rejected attempts, a completed audit scope and an inactive final guard. Library load and native entry have first-line execution guards; no new HIA/C calls, compilers, target libraries, alternate execution route or guests are admitted.

Verification binds the complete source/tool/runtime closure, original-C source provenance, all raw observations and events, exact isolated/retained allocation generations, unchanged complete readonly state, and both parts' identical build/reference identities. Each report must use its expected campaign-local path. The protected child retains the exact command, full stdout/stderr, timeout, exit and stopped process group. A valid unrelated report cannot replace a campaign part.

The workflow's push and pull-request filters each contain the exact sorted `source_paths()` closure plus the fixed original compiler-capsule glob. The closure explicitly includes non-Python tool/stack inputs, the actual restoration helper, source/author/ABI/catalog/reference/tests, qualified sealed loader/replay boundary, this document and the dedicated workflow. Broad source/test/tool globs, root Makefiles, unrelated coverage changes and new components are excluded.

Use fresh stage directories:

```bash
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_relations_dynamic_v1_native.py \
  --build --core-compiler /path/to/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/qualified-tools/disjoint --output /fresh/build
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_relations_dynamic_v1_native.py \
  --run /fresh/build/report.json --output /fresh/native
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_relations_dynamic_v1_native.py \
  --replay /fresh/native/report.json --output /fresh/replay
```

Complete retention preserves successes and failures, every original tool/C pair/build/protected/native/replay observation, source/tool snapshots, compiler-attempt journal, preflights and independent file-only readers. Every regular archive member is size/hash/mode bound and compared with its original bytes on readback. Final independent archive receipts stay outside the archive so they can bind its completed bytes.

Qualification concerns observed exclusive-access dynamic functions. It does not establish instruction-level demand-order equivalence, compile-time constant specializations, concurrent behavior, every physical array size, guest/default adoption, or full Linux acceptance. Absolute source/tool/runtime paths remain part of verification. A fresh-location self-contained restoration claim would require separate successful restoration and execution; complete retention alone does not make that claim.
