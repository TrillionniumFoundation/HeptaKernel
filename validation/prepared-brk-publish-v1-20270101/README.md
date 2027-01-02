# Prepared heap publisher — source and native build evidence

This derivative fixes the heap publisher's assumption that every kernel
page-directory entry is a huge identity leaf. Entry 3 must instead bind the
production copy page table. The new guard validates that entire table and
the retired loader state before publication. The original publisher is
retained unchanged. See the
[implementation contract](../../docs/native-disk-init-prepared-brk-publish-v1.md).

| Check | Recorded result |
| --- | --- |
| Exact source derivation | Original 39 functions preserved except `bp_identity`; one helper added |
| HIA guard source evaluation | 9 tests, 99 guard checks |
| Independent corrected byte model | 11 tests; 14 accepted, 2,164 rejected byte cases; 9 rejected input types |
| Actual separately compiled native publisher | One object, 69,019 text bytes |
| Standalone stack with the original reserve policy | 42,016 / 65,536 bytes |
| Root saved native-object readback | PASS |
| Publisher entry calls and guest executions in this record | 0 |

`native-evidence.tar.xz` contains the complete new native build directory,
all new source and ABI inputs, the corrected independent model and its
original R2 report, a separate root run of that model, and the explicitly
withdrawn R1 record. The original component capsule supplies unchanged
compiler/tool/source identities; `manifest.json` lists every one used from
that dependency and binds its archive digest. Archive members retain exact
bytes and modes under relative `roots/` paths. No extraction or execution
at the original paths is performed.

## Corrected model and retained unsuccessful evidence

The initial independent model translated the producer's decimal guard PTE
incorrectly as physical frame `0x800000`. The actual source literal
`9223372036863160323` is `NX | 0x7ff000 | 3`. The production derivative and
its source evaluator already used the correct value. R1's internally
consistent model test was therefore insufficient and its acceptance is
withdrawn in `brk-copy-geometry-r1.withdrawn.json` inside the archive.

R2 compares the producer's pinned literal directly with the model and the
positive snapshot, and rejects the earlier wrong frame explicitly. Root
also ran R2 with `python -I -S -B`; this catches isolated-mode import issues
as well as the geometry tests. R1 is preserved as diagnostic history and
contributes no accepted cases to the summary.

## Verification

```sh
python3 -I -S -B tools/package_task_pair_image_apply_v1.py \
  --verify-archive validation/prepared-brk-publish-v1-20270101/native-evidence.tar.xz \
  --manifest validation/prepared-brk-publish-v1-20270101/manifest.json
```

The required companion is
[`prepared-shared-vm-component-v1-20270101`](../prepared-shared-vm-component-v1-20270101/README.md),
archive SHA-256
`6b91d0846fff3812ab099819b0b365c882c4049d96c4d6c448953c2762a6c8dd`.
With its original paths available, `make verify-prepared-brk-publish`
rechecks the standalone native receipt without executing its entry.

Runtime object selection must explicitly replace the old publisher with
this new object's complete source and compilation identity. The 120-object
runtime, its outer stacks and full-state guest campaigns have their own
records. This publication changes no default runtime; full Linux acceptance
remains **HOLD**.
