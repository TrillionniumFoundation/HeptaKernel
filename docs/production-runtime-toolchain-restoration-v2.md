# Production toolchain restoration with the original Core receipt

The production runtime's v1 restorer admits Core by its pinned executable
identity. Directory compilation also calls the existing
`linux_dirent64_batch_support.qualify` gate, which requires Core's original
`bootstrap-report.json` beside `native-compiler-rebuilt-2`. A v1 restoration
therefore supplies the production builder's inputs but cannot, by itself,
pass that directory consumer's admission.

[restore_hia_production_runtime_toolchains_v2.py](../tools/restore_hia_production_runtime_toolchains_v2.py)
adds the exact original Core compiler and bootstrap receipt from the existing
ordinary evidence capsule. It invokes the unchanged directory consumer against
the restored Core and Views profile. It preserves v1 as a nested restoration,
so existing v1 catalogs, reports, verification, and build evidence remain valid.
No original report is regenerated or edited.

## Restore and verify

From a checkout containing the four capsules already required by v1:

```sh
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v2.py \
  --output /tmp/heptakernel-production-tools-v2

python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v2.py \
  --verify-only /tmp/heptakernel-production-tools-v2
```

The output must be a fresh absolute canonical directory outside the checkout.
The directory contains:

| Path relative to the output | Contents |
| --- | --- |
| `runtime-v1/` | Unmodified v1 restoration: 3,422 payload files and its original restoration report |
| `core/native-compiler-rebuilt-2` | Original pinned Core compiler |
| `core/bootstrap-report.json` | Original Core bootstrap report, copied byte for byte |
| `report.json` | New v2 restoration report and verified 13-profile builder mapping |

There are **3,424 restored payload files**, one nested restoration report, and
one outer report: **3,426 files** in a successful output. The deliberately
retained duplicate Core compiler keeps the nested v1 tree independently valid.
`restored_files` counts the 3,425 files preceding the outer report.

The v2 report and verified Python API result provide `compilers` and
`runtime_builder_argv`. The latter retains the production builder's exact 13
flags and order. Only the Core path points to the new `core/` component; the
remaining twelve profile paths point inside `runtime-v1/profiles/`.
Consumers should use the array returned by `verify(output)` directly.

For a directory guest that accepts individual compiler arguments, pass
`--core-compiler /tmp/heptakernel-production-tools-v2/core/native-compiler-rebuilt-2`
and its other required profile directories from
`/tmp/heptakernel-production-tools-v2/runtime-v1/profiles/`.

The nested restoration is also independently verifiable with the unchanged
v1 command:

```sh
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --verify-only /tmp/heptakernel-production-tools-v2/runtime-v1
```

`--check-capsules` verifies all pinned inputs and reports
`CAPSULE_INTEGRITY_PASS` without creating an output or claiming that restored
consumer admission ran.

## Preserved provenance

The new [catalog](../validation/production-runtime-toolchains-v2-20261228/capsules.json)
pins the unchanged v1 restorer/catalog, eleven existing consumer source inputs,
and the two exact original Core members. It reuses the existing capsule at
`validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/raw-evidence.tar.xz`.

| Original member | Bytes | SHA256 |
| --- | ---: | --- |
| `qualified-tools/core/native-compiler-rebuilt-2` | 673,903 | `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54` |
| `qualified-tools/core/bootstrap-report.json` | 2,235 | `70c289633b8c2c4d05205575800881068a549458f8bbcf983638858485a4935c` |

The receipt keeps schema `heptakernel.hia-bootstrap.v1`, the original pinned
compiler source identity, clean source commit, and both original successful
standalone rebuild observations. Those are historical observations, not new
compiler executions. Its original file mode is retained.

The unchanged consumer verifies the receipt's schema/status, compiler digest
and size, source digest and commit, clean source state, and two successful
rebuild digests. It also invokes the existing Views validator and checks the
locked prelink source. All of this runs inside the existing read-only,
data-only qualification guard. The new restorer does not execute compilers,
native subjects, or guests.

## Readback and refusal behavior

Before creating the output, v2 checks all **6,954 regular members** of the same
four pinned capsules used by v1. It uses the existing descriptor-relative
writer, strict member admission, canonical path checks, and complete tree
readback. The Core compiler and receipt have separate destinations outside
the nested v1 tree; neither can be silently inserted into an existing v1 cache.

Verification first admits the exact v2 payload inventory, then runs the
unchanged v1 verifier and the original Core+Views consumer. It checks the
saved outer report's identities, zero-execution accounting, original receipt,
nested report, consumer result, and complete builder argument mapping.
Changed receipt bytes, a stale restorer/catalog, extra files, a different Core
argument, or an altered original qualification are refused.

The tests call the real consumer with the compiler-only v1 Core path and
observe its missing-receipt refusal. They then admit the restored original
receipt, check the complete v2 tree and independent v1 verification, and verify
refusal of altered source commits, dirty source state, missing/failed
rebuilds, wrong source/compiler digests, corrupted receipt bytes, and rewritten
builder mappings.

```sh
python3 -I -S -B tests/test_hia_production_runtime_toolchain_restore_v2.py
```

This closes the portable **Core bootstrap-receipt input** gap for consumers
that require the original report. It does not change the production profile,
establish a new bootstrap, qualify a guest run, restore every historical tree,
or close the project's full Linux acceptance gates.
