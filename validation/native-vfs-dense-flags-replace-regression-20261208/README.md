# Existing replacement guest after dense-seek and flags integration

The unchanged `tests/test_guest_native_vfs_unified_replace.py` passes against
the default native VFS composition containing the new dense-seek and status
flags providers. This is a compatibility regression for the changed default
composition. Full Linux acceptance remains **HOLD**.

The default native bundle admits 11 objects, 21 ABI records and 10
relocations. Adding the guest packet and staging objects produces 13 objects,
24 records and the same 10 relocations. Counts come from the retained native
prelink receipts. The existing test and its assertions were not edited.

## Observed results

All ten runs perform actual file-backed exec. Each row below ran on both
QEMU PC and Q35, with the same result and counts on each board.

| Case | Result on each board | Raw captures per board | Unified routes per board | First production-model disagreement |
|---|---|---:|---:|---:|
| Production | PASS | 78 | 71 | None |
| Router truncates the 64-bit result | DETECTED | 39 | 33 | Phase 38 |
| Stage-out copies only half the user window | DETECTED | 50 | 44 | Phase 49 |
| Router omits `dup2` | DETECTED | 75 | 69 | Phase 74 |
| CPL3 probes the private reply address | REFUSED | 38 | 32 | Refused before a model disagreement |

The two positive runs together retain 156 raw captures, 142 unified routes,
284 native staging calls and 568 immediate stage records. All 156 positive
captures have the intended nonzero high 32 syscall-number bits. The full
64-bit seek result `4294967309` survives the router, staging and return path.

The identical 3727-byte ELF also executes on Linux 6.18.64 and exits with
status zero. The real-Linux reference records 37 matching setup calls, the
same full-width seek result, and replacement results `[6, 1, 6, 0, 0]` with
set and cleared close-on-exec flags checked inside the ELF. Its SHA256 is
`c673405d97e128e72fb0df391c1cd627b5c003a1c97ad0d720d79487ee1f99d6`.

The original test's model, controls and bounded ownership argument are
described in [the replacement guest document](../../docs/native-vfs-unified-replace.md).

## Retained evidence

| File | Contents |
|---|---|
| `receipt.json` | Compact results, exact invocation, source identities, archive/index/report hashes and scope |
| `report.json.gz` | Byte-exact compressed original final report |
| `complete-evidence-manifest.json.gz` | Every archive member's path, original byte count, SHA256 and permission mode |
| `complete-evidence.tar.xz` | Complete original execution tree, external log and pristine source overlay |

The archive contains 2,082 regular-file members and 98,250,146 original
bytes, compressed to 2,712,008 bytes. Its SHA256 is
`86fa22e75bad891cc9a72e5aeb08eefa21eaec5ee2f83ea2253fe9d4c80960e3`.
The uncompressed original report has SHA256
`d9b5aaddb8f3c0d52d463c2af47b5cc4c569b31e814c83370547e2718a51a8c4`.

The archive uses three namespaces:

- `execution/` retains every file in the original output directory: full
  reports, raw logs/frames/stages/traces, independent model receipts, all
  ten guest outputs, kernel and ELF binaries, native compiler outputs,
  sealed-link evidence, controls, real-Linux reference and worker workspace.
- `execution.log` is the original external process output, whose exit status
  was zero.
- `inputs/` is a 225-file pristine source overlay: 219 inputs frozen by the
  guest and six additional provider sources frozen by the nested native
  builder. The original receipts retain their separate input lists. The
  six additional files are enumerated in `receipt.json`.

Every archive member was reread after compression and compared with its
index for exact bytes, SHA256 and mode. All original files were reread
unchanged afterwards. Original file bytes and permission modes are retained;
owner and time metadata alone are normalized. No original successful report
was edited to create the package.

All 225 frozen inputs were also compared with the integration worktree.
The receipt records the exact router, builder, provider, original guest-test
and host-model file identities. Host-only model files that the guest does
not freeze are explicitly identified as such and retained in the worker
workspace; their presence is not claimed as execution of the separate host
qualification. The isolated worktree had separately integrated dependencies,
so its parent commit alone does not describe the tested source composition.

## Reproduction

The original command was run from the isolated `seek-guest` source tree:

```sh
python3 -I -S -B tests/test_guest_native_vfs_unified_replace.py \
  --compiler /workspace/scratch/1e41ad526045/heptakernel-tools/core/native-compiler \
  --kernel-compiler-dir /workspace/scratch/1e41ad526045/heptakernel-tools/kernel \
  --capture-compiler-dir /workspace/scratch/1e41ad526045/heptakernel-tools/syscall \
  --link-views-compiler-dir /workspace/scratch/1e41ad526045/heptakernel-tools/link-views-bootstrap-r1 \
  --link-subviews-compiler-dir /home/agent/heptakernel-cfe9/toolchains/subviews \
  --qemu /workspace/scratch/1e41ad526045/heptakernel-tools/qemu-system-x86_64 \
  --qemu-binary /workspace/scratch/1e41ad526045/heptakernel-tools/qemu-root/usr/bin/qemu-system-x86_64 \
  --output /home/agent/heptakernel-cfe9/unified-replace-regression-r1 \
  > /home/agent/heptakernel-cfe9/unified-replace-regression-r1.log 2>&1
```

For source recovery, extract into a new directory, copy
`execution/workspace/arch`, `src`, `tests`, `tools` and `compatibility` into
a new source directory, then overlay `inputs/` at its root. The overlay
restores pristine fixture sources before the test derives its worker
fixtures. Supply separately qualified compiler and QEMU paths and a fresh
output directory. Absolute paths in the original receipts describe the
original run; their archived files are under the namespaces above. Compiler
and tool identities and their qualification receipts are retained, without
changing the original qualification contracts.

## Scope

This run exercises existing replacement, I/O, lifecycle, full-width result
and staging behavior with the new providers included in the default bundle.
It does not execute the new `SEEK_DATA`/`SEEK_HOLE` or `F_GETFL`/`F_SETFL`
commands; their inclusion is not counted as new command coverage here.

The existing eight-descriptor/two-inode RAM state, one already mapped
4096-byte user window and private staging buffers remain bounded. The
private-address control proves the fixed mapping refuses the user probe; it
does not establish general faultable user-copy recovery. Assembly bootstrap
and transport and separate exec/exit ownership remain. This evidence closes
the regression check for this composition and does not close any complete
Linux gate or syscall obligation.
