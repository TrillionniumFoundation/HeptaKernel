# Anonymous bitmap coordinator: real-object component gate

The existing disk_init_anon_coordinator_linux_bitmap_v2.hepta now has a successful build with its real providers. This evidence does not install a default runtime or qualify a physical guest.

## Measured result

- Eight real HIA objects, each compiled twice with an empty PATH: 16 subject compiler invocations.
- One additional compilation of the locked ordinary native prelink gate and two actual gate calls.
- Five ordinary providers admitted with result 0. Removing the allocator leaf while retaining the adapter import is rejected with result 10.
- Four ordinary VM imports bind to contract-one providers. The two privileged imports bind to the actual arena publish and zero sources through the existing kernel compiler and public-symbol-only adaptation.
- All eight complete text bodies, declared relocations, and original contract-three privilege metadata bind to the final shared object. Nine exports; no unresolved imports.
- 141 source inputs and 231 generated or frozen artifacts are retained.
- No entrypoint of the eight kernel subject objects, privileged terminal, or guest is executed. Native compiler and ordinary prelink execution are recorded separately.

| Component entry | Body bound | Return address | Required capacity, using the existing 3x + 4096 policy | Evaluated budget |
| --- | ---: | ---: | ---: | ---: |
| native_disk_init_anon_init | 17,224 B | 8 B | 55,792 B | 65,536 B |
| native_disk_init_anon_syscall | 24,104 B | 8 B | 76,432 B | 262,144 B |

The init budget is the candidate component budget for the existing 64 KiB boot stack. The syscall budget comes from the unchanged separate_stack_bytes.syscall policy. The complete guest image, its actual stack extents, and caller or interrupt entry overhead require a separate proof. General mixed-profile admission, physical ownership, default selection, and full Linux acceptance remain unqualified.

## Evidence

receipt.json is the original compact measurement receipt. original-compiler-qualifications.json is the original output of both existing compiler validators. Neither JSON file was numerically decoded and rewritten in JavaScript.

raw-evidence.tar.xz contains 234 regular files: the complete native output directory, the compact receipt, and the original compiler qualification receipt. manifest.json binds every member by bytes, SHA256, and mode. The archive was reopened and every member compared with its manifest and original local bytes.

Archive SHA256: 30713d637a4bd21402e702f5356645821c2b8578d001fec87eb828742fb2611c.

Earlier failed recovery attempts against the thin compiler payload are not counted as qualification. This successful run used the complete original kernel and VM-view profiles restored into a fresh directory from the original archived compiler cohort.

## Reproduction

Run tests/test_disk_init_anon_coordinator_linux_bitmap_v2_native.py with all five arguments: --core-compiler (the core native-compiler-rebuilt-2 executable), --views-compiler-dir, --disjoint-compiler-dir, --kernel-compiler-dir, and --vm-views-compiler-dir. Supply --output with a new directory outside the checkout.

A source-only run accepts --source-only --output /tmp/anon-bitmap-source-fresh. It does not replace the compiler, object, native prelink, relocation, or stack checks.
