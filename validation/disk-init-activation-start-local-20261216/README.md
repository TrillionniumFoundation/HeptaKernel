# Activation coordination: original evidence and validation scope

Source baseline: `6770d53e03cf941edd9528bb9461ac1d3e0f30cc` (94 original native objects).
Evidence frozen at 2026-12-17 05:07:42 UTC. This change integrates the original HIA
activation coordinator as object 95 and replaces two assembly-owned IDT/TSS
observation publications with one guarded native call.

## Executed results

- Fresh original three-object component compilation and its unchanged host campaign passed:
  932 original entries (926 guarded and six inaccessible bad-shape cases), 34
  recompiled controls, 966 total native coordinator entries, and 1,400 controlled
  provider imports. Host execution did not execute privileged instructions.
- All 151 new production refusal-control functions executed in documented unit
  scopes: 64 original metadata/text/ABI/inventory controls, three retained-reader
  controls, 40 actual boot instruction controls, 16 symbol controls and 28 physical
  range controls. The retained-reader fixture is explicitly structural.
- The actual 95 original native objects were linked with the actual new startup
  assembly, using sealed snapshots. ELF64 and ELF32 bind the original 95-object
  inventory, all 30 assembly calls, all original roots, the 24+5+9 byte activation
  transport, original IDTR data and the complete 1,664-byte two-caller metadata.
- All three complete machine-code stack proofs passed on that relink: boot
  65,056/65,536 bytes, fault 16,048/16,384 bytes and syscall 172,048/262,144 bytes.
  This is not a fresh whole-source native build. The original 94-object strict
  672-byte metadata observer also passed on a separate real 94-object link, and
  correctly refused the 95-object image in all three old strict entry points.
- The workflow retains the previous 90 targets and adds two, for 92 total. The
  unchanged twelve compiler profiles, original runtime guests and original stack
  capacities are preserved. YAML, shell syntax, Python receipt AST and make dry
  runs were checked; a dry run is not a passed test campaign.

## Preserved original failures

The first metadata-control attempt failed with ENOSPC on the shared workspace.
The second attempt used a separate /tmp output and the same production controls.
The first boot relink unit attempt rejected ELF32 projection of the SHN_ABS
HIGH_ALIAS constant because the unit compared every physical dictionary field
verbatim. The second attempt permits only the exact non-addressable SHN_ABS
constant projection and continues to compare every physical range and addressable
symbol. Both attempts and their original outputs remain in the archives.

The previously published 91 and 92 CI campaigns failed at a stale 90-object
assertion in the exec-fetch guest test. The 94 layer corrected that current-image
assertion and the other equivalent guest assertions. The 92 CI log and observation
are retained alongside the full local 92 partial archive, including the subsequent
SIGKILL failures; they are not presented as a passed complete campaign.

## Outstanding qualification

No full 95-source native builder or 95 guest campaign has been run in this local
evidence. The exact 94-source full build is proceeding independently on desktop,
followed by its original 90-target gate. Its complete checkout discovers 466
source inputs, while the earlier partial cloud staging discovered 455. Both
source manifests and the eleven-path difference are retained. This 95 partial
staging closure has 462 verified source inputs; the complete-checkout count will
be measured independently.

Full Linux acceptance remains HOLD. These startup migrations do not close the
Linux syscall, driver, scheduler, SMP or whole-system rewrite obligations.

## Files

The component archive retains 686 members. The boot relink archive retains 154
members, both attempts, both ELF formats, all 95 original native object snapshots,
the exact verification scripts and candidate/proof source files. Archive receipts
record per-member lengths and SHA256. The unit-validation index records original
commands, all control counts, source-custody checks and explicit execution scope.
