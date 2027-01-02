# First-exec eight-frame materialization

The new Kernel-profile HIA terminal copies the six admitted user pages and the
two separately prepared page-table pages into the eight frames already handed
to the exclusive exec terminal. Its source is
`src/disk_init_exec_materialize_v1.hepta`, with a deterministic author and
a separately versioned six-word ABI.

The entry receives the current full-width table-builder return, the current
full-width original handoff return, and the exact context/work pointer-length
pairs (122880 and 522800 bytes). Incorrect extents or nonzero current returns
are rejected before payload access. Both returned statuses must come from the
real calls on these same original allocations. No copied lease, saved zero or
magic grants physical ownership.

## Before the first data write

The terminal checks resident kernel geometry, current CR3, selected original
paging parents and supervisor identity leaves. It binds the complete pending
frame/arena record to the single TERMINAL_OWNED lease, compares official PMM
after bytes, excludes all six old initial frames and all 64 old anonymous
slots, and checks all eight new frames for range, alignment and uniqueness.

Physical-frame range and alignment checks branch before an address-dependent
identity-mapping read. This ordering also rejects an all-ones supplied frame
without dereferencing a derived address.

All six source pages are compared with their complete admitted packet pages.
Every binder record, terminal-table header word, reserved byte, complete PD/PT,
code/data permission and zero anonymous candidate is checked before copying.
The loop covers the last PT entry as well as every earlier entry.

Success performs exactly 8192 aligned four-byte stores, covering all 32768
destination bytes. The original six transport/mode/geometry helpers are retained
byte for byte. Context, work, old pages, embedded anonymous tables, existing
parents and syscall frame receive no writes from this component.

## Executed development checks

For source SHA256
`b8cbd6cefdfe22b1ae2ed115a341f0b91ed77392817ba84ee94a4c5b9850e7b8`:

- The fixed original Kernel compiler accepted the complete 59398-byte source
  twice. Both 41704-byte ELF objects had SHA256
  `47de3f88eb6d5f941bf152a449656b125305b793348f0fdff54bd379ad5723f0`.
  The complete original compiler qualification was equal before and after.
- The entire source entry passed 51 owned-array/model cases. Four source
  weakening controls were rejected: ignoring the current handoff return,
  skipping the last PT word, skipping the final word of each page, and
  omitting the eighth destination page.
- Positive cases cover both generation parities, a high-bit generation and
  two PMM arenas. Failure cases cover full-width statuses/extents, mode,
  identity, malformed/overlapping/old frames, complete metadata and final
  table/source bytes. Refusals make zero modeled stores.
- The original interpreter and its 20000000-instruction entry limit remain
  unchanged. Its original PMM plus reserve/handoff bodies produce the fixture
  leases. The new adapter models only named register operations and registered
  owned memory; it does not execute x86 instructions.

The packet/table contents and prior table return in this model are controlled
fixtures. These checks therefore establish component source behavior, not the
whole admission-to-terminal caller or physical provenance. Generated objects
have not been executed by this checkpoint. Native-subject calls, guests and
actual hardware stores remain zero.

The first pre-guard compilation was observed before an executor reset and its
temporary raw files were lost. Source was regenerated to its exact earlier
identity, then the explicit pre-dereference guard was added. The figures above
refer to fresh subsequent compilation of the corrected source; no missing raw
execution is relabeled as recovered evidence.

## Next hardware boundary

The caller owns the terminal lease after the original handoff, including any
later refusal. The old phase-one abort cannot consume it and its phase cannot
be rewritten. This terminal assumes resident stable roots and one exclusive
BSP with interrupts/direction clear, no nested/NMI/preemption/SMP/DMA work and
no synchronous memory fault. It provides no arbitrary fault rollback.

The next terminal stage must initialize the selected inactive embedded
anonymous table, install the replacement topology, retire both low/high aliases
and the required TLB state, settle physical old-page ownership, publish the
precise current-MM/FD/pin fragments and finally install the actual return frame.
Those stages, repeated exec, a complete linked callback stack, default-runtime
adoption and full Linux acceptance remain open. Existing profiles, allowlists,
owners, planners and runtime consumers are unchanged.

## Complete modeled-array CI retention

`tools/exec_materialize_v1_ci.py` and the dedicated `native-disk-init-exec-materialize-v1.yml` workflow freeze 130 exact source, capsule, lock and validator inputs from the current checkout. The workflow restores the unchanged 13 compiler profiles, invokes the original Kernel compiler twice on the complete materializer, runs all 51 fixed cases and four weakening controls, and repeats the original full toolchain verification. Every compiler command retains its exact stdin, stdout, stderr, exit status and arguments. The generated Kernel ELF is not executed by this workflow.

The source traces now retain each entry argument, modeled register value, region address/extent and privileged read operation. A separate saved-array reader replays every modeled write against the retained before bytes, checks each modeled read against its unchanged input array, compares all resulting arrays, and requires all 47 ordinary refusals to have zero stores. It also checks all 32,768 copied bytes in each of the four positive cases and rejects all four source weakening controls. A fresh local complete campaign and this independent reader passed with source-model report SHA256 `8a851a9da4460f1483dfb33c370cc45c57266ad69a7186d61b6c1baf58fe4012`.

The hosted workflow archives the original restored tools, frozen inputs, both compiler streams, all before/after arrays and all read/write traces using the unchanged mode-preserving archive helper and full member readback. Successful hosted completion and its artifact identity are recorded separately after the run; adding the workflow is not itself execution evidence. Actual table-provider/caller provenance, guest stores, page-table publication, old-owner retirement and default runtime integration remain separate work.

## Recorded hosted compilation and modeled-memory result

The dedicated workflow completed successfully at commit `a5eed11c34c3345feb8b2b3fd15c5f405d0a34f1`: [run 53257508309](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53257508309), job `164928660819`. Its `MATERIALIZER_CI_PASS` summary confirms all 130 frozen inputs, unchanged original qualification, two fresh 41,704-byte ELF outputs with SHA256 `47de3f88eb6d5f941bf152a449656b125305b793348f0fdff54bd379ad5723f0`, all 51 fixed cases, four rejected controls, four complete eight-page successes and 47 zero-modeled-store refusals. Independent complete-array replay produced exactly the same report SHA256 as the local campaign: `8a851a9da4460f1483dfb33c370cc45c57266ad69a7186d61b6c1baf58fe4012`.

The unchanged archiver verified all 5,821 members. [Artifact 18449831379](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53257508309/artifacts/18449831379), `exec-materialize-53257508309-1`, is a 33,639,745-byte ZIP with SHA256 `76e25bc46798e7a0788c432fb9826bbf6266852b33e93e4174d02cb9d3da98af`, expiring `2027-02-01T06:07:34Z`. It contains the mode-preserving tar and its independent member-readback index. This is a hosted artifact, not a Library save or indefinite-retention claim.

This run performs zero generated-subject calls, zero guest executions and zero actual hardware stores or publications. It closes reproducible whole-entry source semantics and native compilation for this terminal snapshot; the separate privileged guest and actual caller composition remain open.
