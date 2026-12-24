# Opt-in native Linux VMA normalization inside original owner transition v2

This candidate connects the verified native anonymous mmap VMA flag plan to the existing real HIA default-task-domain owner **private proposal and validation** machinery. It does not change the original deployed owner source, privileged mapping entrypoint, or live current state.

## Original-provider binding and stack result

The original top-level transition source is fixed at SHA-256 `05cbba4ca28d14fcbe21789a268e05286e8d59b02aeaa2a09def256fca6ecaae`. The authoring tool materializes a reversible opt-in clone: rename only the two top-level exports, add the existing native VMA-plan import, replace the single shallow original bounds-check call, and append its gate helpers. The inverse is byte-identical to the original source. The remaining seven original complete native provider objects retain their existing exact ordinary-behavior object pins.

Why not a one-shot wrapper? The unchanged 64KiB stack policy (three times complete bound, plus 4096 reserve and existing external return accounting) rejected an actual compiled nested caller at 75,424 bytes required. Even a minimal one-call validator wrapper required 67,168 bytes. Both rejected sources are retained only as test fixtures. The new clone keeps the deepest original calls top-level and inserts the new VMA gate on the shallower conversion/bounds path. Its two native complete stack bounds are 20,192 and 20,224 bytes (required 64,672 and 64,768), identical to their original counterparts. The combined nine-object graph passes the unchanged cap24 native prelink gate, with 35 ABI records and 15 relocations.

## Exact adopted profile inside private proposal

The original request plan has already checked current state, request phase and syscall number, original bounded request policy, real first-fit address and capacity. Only original successful nonempty mmap disposition enters the new check. It uses the actual original selected address plus original mmap protection and flags to call `native_linux_x86_anon_mmap_vma_plan_v1` in a temporary 104-byte subrange of the original zero padding. This is the already supported fixed private anonymous RW profile (prot3, flags34), not generalized Linux mmap: expected effective prot3, key0, VMA flags0x73 and pgoff equal to selected address >> 12. All temporary bytes are restored to zero on either result.

The original return-only mmap (e.g. ENOMEM) does not enter the profile gate. Existing original mprotect/munmap behavior is not broadened or altered. Existing owner immediate exclusive page permissions are not replaced by a Linux private-write COW PTE template, which requires the still-unimplemented broader COW mechanism.

## ABI and authorization boundary

- `native_linux_x86_anon_owner_mmap_prepare_v2(envelope:readbuf,current:readbuf,proposal:mutbuf) -> u64`: original three-root sizes 128, 122880, 524288.
- `native_linux_x86_anon_owner_mmap_validate_v2(envelope:readbuf,current:readbuf,bundle:mutbuf) -> u64`: original three-root sizes 128, 122880, 1048576. The first half is the original prepare proposal and the second is private validation work.

The two functions retain the original complete copied envelope/current snapshot, encoded owner generation, exact proposal and original recomputation/checks. The original current and envelope remain immutable. A failed prepare may write its private diagnostic proposal exactly as the original did; this is **not** a public commit. Validation never changes the first proposal half, and early stale/invalid proposals leave work intact according to the original refusal path. Same-epoch exact-content validation is read-only and idempotent in the original contract; different buffer addresses carrying exact identical content are permitted. Incorrect encoded configuration extent, stale owner epoch/current bytes, and tampered proposal are refused. No physical address identity proof or anti-replay for a live commit is claimed.

There is deliberately **no live/public publish export**. Physical zero, PMM lease publication, hardware page-table/TLB ownership, CPL3 syscall return, COW fault ownership and commit authorization remain separate unimplemented/unqualified gates.

## Reproduce actual native integration

```sh
make -f tools/linux_x86_anon_owner_mmap_native.mk test-native-linux-x86-anon-owner-mmap \
  OWNER_CORE_COMPILER=/path/to/qualified/core/native-compiler-rebuilt-2 \
  OWNER_DISJOINT_DIR=/path/to/qualified/disjoint \
  OWNER_VIEWS_DIR=/path/to/qualified/views
```

The original unchanged eight-object builder must complete and reverify its exact report, or a previously built exact report from the same workspace can be supplied using OWNER_REFERENCE_REPORT. The test verifies original complete object/source identities; materializes and verifies the exact clone; runs the original native gate on the new graph; analyzes all complete exports against the unchanged stack policy; and calls actual original and new native entries on guarded complete allocated state/workspace fixtures. It compares whole native proposal and validation outputs to each other and to the independent original model, including actual first-fit, full-owner capacity, generation overflow, original permission/profile refusals, stale/tampered/skip-prepare checks, and executable wrong-profile/provider controls. It also reruns both actual rejected stack alternatives rather than lowering the limit. This establishes an opt-in native owner proposal integration, not live physical acceptance.

The fixed gate receipt records 16 native state initializations, 248 complete original/new/model prepare comparisons over 36 distinct current snapshots, 185 complete native validations, 81 checked nonempty mmap proposals with 231 private zero obligations, 40 original mmap return-only proposals, 64 existing non-mmap proposals, 63 original prepare refusals, 24 malformed extent controls, 15 stale/tamper/skip validation refusals, and three actual native semantic mutants. All 23 export stack graphs meet the original policy; the original unchanged maximum is 65,104 bytes required. No guest or live publish action occurred.
