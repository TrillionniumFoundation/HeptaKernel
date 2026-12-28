# Production anonymous-memory configuration owner v1

The production bootstrap currently supplies a 256-byte `HKVMC001` header as static assembly data. This module moves generation of that header into an admitted native HIA function. It uses the production 65,600-byte system-context layout and the existing `runtime_state+16` phase slot. The separate bitmap guest uses a different layout and receipt; this production module has its own contract.

## Interface and state transition

`native_disk_init_anon_config(state: mutbuf[65600], phase: readbuf[8], request: readbuf[32]) -> u64` uses six machine argument words under `hepta.hia.program.disjoint.v1`. The caller supplies three disjoint roots. The request contains the actual system-context address, the original PML4 address, the kernel end, and version 1. Actual pointer identity is established by the final caller and ELF binding; the component itself validates the numeric request.

Admission checks occur in order: exact root lengths; full 64-bit phase equal to 8; request version, alignment, bounds and disjoint geometry; then initially empty bytes in [0,4096) and [8192,40960). Geometry checks bound complete state and table extents before addition. Every refusal preserves every byte of all three roots. Successful initialization writes exactly [0,256), leaves the phase and request unchanged, and preserves the preexisting PMM metadata, pool, paging header and claim storage.

The 32 output words describe the production image, original page tables, anonymous context, two anonymous page tables, virtual range, pool and claim arenas. Their independent value oracle is in `tests/test_disk_init_anon_config_v1.py`.

## Verified native behavior

The retained run compiled the production function and seven deliberately incorrect HIA variants twice each under empty PATH (16 subject compilations), then admitted all eight object graphs before linking. It executed 246 production calls with exact guarded roots, including 14 successful initializations and 8 repeated-live-root refusals. Both beginning- and end-aligned guard placements were exercised. Read-only roots were mapped read-only.

Seven compiled variants were detected through their returned values or complete output bytes, with no fault used as the success criterion: ignoring phase; truncating its high bits; skipping the first or last required empty byte; admitting overlapping geometry; writing the wrong second table address; and writing the first header word at the wrong offset.

The separate saved replay checked 31,590,624 before/after bytes, the complete call inventory, guarded region identities, source inputs and saved artifacts. The root review reran only this replay and executed no compiler, native subject or guest. Its durable process completed successfully with exit code 0.

| Evidence | Result |
| --- | --- |
| Production native calls | 246 |
| Successful initializations | 14 |
| Repeated-live-root refusals | 8 |
| Compiled incorrect variants detected | 7 |
| Subject compilations | 16 |
| Prelink admissions | 8 |
| Complete before/after bytes in saved replay | 31,590,624 |
| Guest executions in this component qualification | 0 |

## Production caller candidate

`tools/author_disk_init_anon_config_boot_v1.py` derives `arch/x86_64/disk_init_anon_config_boot_v1.S` from the byte-pinned callback-dispatch bootstrap using exactly three reversible edits:

1. Insert the configuration call immediately after the successful loader-alias retirement guard and before the original anonymous-start call. The returned status is checked as a full 64-bit value.
2. Add a read-only 32-byte request containing the linked system-context, PML4 and kernel-end addresses.
3. Replace the old static 32-word header with zero-initialized storage owned by the HIA configuration function.

The derivation retains every other byte of the original assembly when these edits are inverted. It increases assembly call sites from 25 to 26, preserves the original root storage and anonymous-start arguments, and assembles successfully. The existing default bootstrap remains selected until the complete production ELF and guest qualification are completed.

## Reproduction

Run commands from the repository root using fresh output paths outside the checkout:

```sh
python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output ../anon-config-tools
python3 -I -S -B tests/test_disk_init_anon_config_v1.py \
  --core-compiler ../anon-config-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-directory ../anon-config-tools/qualified-tools/disjoint \
  --output ../anon-config-native
python3 -I -S -B tests/test_disk_init_anon_config_v1.py \
  --replay ../anon-config-native/report.json --output ../anon-config-replay.json
python3 -I -S -B tools/author_disk_init_anon_config_boot_v1.py --check
```

Saved reports contain original absolute paths to prevent silently reassigning identities. To inspect the original evidence, extract the archived native tree and review its manifest and raw calls. A fresh reproducible run creates a new path-bound report; it does not rewrite the original run.

## Scope

This is production-layout component qualification and an assembled caller candidate. Complete production ELF pointer/call binding, four-stack geometry, actual runtime guest boot, and default selection remain required. The source contract deliberately keeps qualification claims separate from source semantics. Whole-Linux acceptance remains HOLD.
