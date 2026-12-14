# Original local TLS base-commit compilation and normal hardware observations

## Observed result and source identity

The original HIA object compiled twice at `45f63c3770f634fb2aa8798a9f67d605e96d6bc9` and the complete normal fixture passed at `587a358d400b77a920a2cc086d0acd2e0f1be580`. This directory retains those executions, not a rerun. The later CI source `8140d9541d9456d6ba2e04b9025741f74ef89398` preserves all 24 compile inputs and all 28 normal-fixture inputs byte for byte. Its independent CI has not been counted as a success here.

The original native compilation occurred at 2026-12-14 19:40:19.986 through 19:40:20.361 UTC. It produced two identical 10,568-byte objects, SHA256 `271e8cb8132d2d8c64965b6da8f6bac456d155c36a1e843bb27c217fe3536cab`, using the exact 912,902-byte b610 compiler. The native report deliberately says `COMPILED`; compilation itself executed no subject. The normal observation command then ran at 20:06:06.737 through 20:06:08.750 UTC, returned zero and retained empty strict Git status before and after. It reused the original object with zero additional native compilations.

## What the normal fixture observed

PC and Q35 each ran eight configurations and sixteen steps. The original 9,457-byte HIA text, full metadata and complete allocated load bytes remained bound through the linked image, boot image and before/after guest observations. There were two guest boots and 256 original HIA entries:

| Observed outcome | Count |
| --- | ---: |
| Successful base commits | 64 |
| SET_FS / SET_GS successes | 32 / 32 |
| Actual selected-base changes / unchanged values | 28 / 36 |
| Successes with a nonzero unselected selector | 32 |
| Successes repeated on the same allocation | 32 |
| Normal precommit refusals | 192 |
| Shape refusals | 80 |
| Stale four-word expected snapshot refusals | 64 |
| Option / base-limit / selected-nonzero-selector refusals | 16 / 16 / 16 |
| Refusals preserving an old APPLIED receipt | 192 |
| Nonzero returns authorized by the independent oracle | 0 |
| Complete before/after hardware states | 512 |
| Full backing bytes compared | 114,688 |
| Full guard bytes compared | 65,536 |

The source-admitted WRMSR-path count is 64. This is not a direct instruction trace. The fixture establishes the caller's CPL0 and active-kernel-GS setup, uses valid selectors and allocated identity-mapped base arenas, and observes preservation of active kernel GS, the unselected base and both visible selectors. No HIA object was loaded or executed in the host.

The component stack bound is 5,048 bytes and requires 19,264 bytes under the original policy. The complete normal fixture has a 5,104-byte transitive bound and requires 19,408 bytes within the unchanged 65,536-byte boot stack, with multiplier 3 and reserve 4,096. QEMU 10.0.13 is identified by complete binary SHA256 `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

## Complete original evidence

`complete-evidence.tar.xz` contains 102 retained files plus its complete manifest: all 39 original native-output files, all 53 original normal-output files, the exact compiler, the original QEMU invocation wrapper, original execution/stdout/stderr/source records and the derived source binding. Every member was read back and compared byte for byte with its retained original. Archive SHA256 is `deeb1d3fc20a87b7146ac271e7d143c3a95943a62abc981d548584b8c0ef77a9`; size is 301,400 bytes.

`first-compile-evidence.tar.xz` separately preserves the earlier 46-member compile-only archive, SHA256 `b32a1f36c3eb57f5618246a651874d11e0ff9678ef0e4f68fc25bcf10907358d`. These archives overlap deliberately to retain the original compile checkpoint; their records are not additional executions. The two report gzip files decompress to the original reports without modifying paths or values. Installed QEMU and host-tool distributions are identified in the original reports but are not duplicated in these archives.

`source-binding.json` compares every captured source with its exact Git blob at the original compile/normal commits, the unchanged CI source and the clean local checkout. `proof-manifest.json` binds every other file in this directory. Archive creation, readback and report packaging execute no compiler, privileged subject or guest. The normal driver already replayed its complete saved observations independently after the original boots.

## Remaining integration limits

An old APPLIED receipt can survive a refused call. The oracle's rejection of a nonzero return does not prove integration of that rule in a trusted production caller. Every caller must bind the current return to its current protected request and task identity; the stale phase field alone is not authority.

This is the zero-selected-selector, single-BSP normal component. It does not clear a nonzero selected FS/GS selector, implement default syscall 158, commit cached task state, establish plan-pending ownership, copy GET results to userspace, or prove migration/NMI/nested-entry exclusion in production. No IF/DF refusal, postwrite mismatch, exception path, rollback, fault probe, protected-page probe, invalid-memory probe or modified-instruction subject was executed. Receipt publication is not established as atomic.

`runtime_qualified=false`, `full_linux_acceptance=HOLD` and `full_hia_rewrite_complete=false` remain explicit. This record closes the bounded normal hardware base-write component only.
