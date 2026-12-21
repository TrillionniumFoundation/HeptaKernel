# Native GS/SYSCALL coordinator evidence — 2026-12-20

The accepted component batch is `qualification-r2`. It qualifies the closed
five-word `native_disk_init_syscall_start` HIA coordinator, its retained GS and
SYSCALL setup function bodies, and the component's saved evidence checks. The
default disk runtime is qualified separately. Full Linux acceptance remains
`HOLD`.

## Accepted results

| Check | Observed result |
| --- | --- |
| Kernel profile | `hepta.hia.program.kernel-tlb.v1` |
| Production object | 1 closed object; 0 imports; no external ABI metadata |
| Native `.text` | 6,069 bytes |
| Retained predecessor function bytes | 5,384 bytes, each present exactly once |
| Reachable stack | 4,728 bytes |
| Required reservation | 18,304 bytes under `3 * (reachable stack bytes + 8) + 4096` |
| Admitted reservation | 65,536 bytes, unchanged |
| Component compilation | Caller, GS and setup each compiled twice with empty `PATH`; 21 exact saved compile artifacts |
| Host control-flow campaign | 144 ordinary-provider calls passed |
| Compiled incorrect controls | 4 controls, 576 total calls; each produced oracle mismatches |
| Privileged production calls on host | 0 |
| Exact production object guest campaign | 6 images, each on PC and Q35; 12 boots |
| Actual guest transitions | 4 `SYSCALL` entries and 2 `SYSRET` returns |
| Hardware refusal boots | 10, with refusal before user entry |
| Saved-record refusals | 23 rejected records, including 6 private byte changes with refreshed hashes |
| Independent saved readbacks | Component, host, guest and refusal campaign all passed |

The guest observer reads GS base, kernel GS base, STAR, FMASK, LSTAR and EFER
independently. The successful fixture reaches CPL3 and executes the syscall
round trip. The five refusal fixtures cover GS callback, setup GDT, setup STAR,
setup target and stale GS state on both machine models. Guest images bind the
complete production `.text` and the actual call target to the compiled object.

The host campaign keeps the coordinator body and replaces both privileged
providers with pure integer functions. It checks all five arguments, provider
order, the high-half target adjustment and full 64-bit provider status. The
compiled incorrect controls truncate the GS status, swap GS arguments, omit
the alias, or change the EFER snapshot. These host calls qualify control flow;
the separate guest campaign qualifies the privileged object.

## What changed from the historical batches

The production HIA source, ABI contract and native object are unchanged from
`component-r1`. Both the complete source binding and the production object hash
were compared before packaging. Two component source-closure entries changed:

1. `tests/disk_init_syscall_start_build_support.py` now requires the complete
   current source and tool inventories, the exact caller object inventory and
   exactly the GS/setup predecessor roles. Each saved source must be the
   expected repository source for that role. Two compiler stdout files must
   equal the saved raw object, and both stderr files must be empty.
2. `tests/test_disk_init_syscall_start_saved_records.py` is a new member of the
   component source closure. It checks that inconsistent saved records are
   rejected at the intended verification condition.

The strengthened verifier reads the actual ELF type, machine, export name,
symbol binding/type, visibility, section and extent. It checks that the object
has no imports, nonempty relocations or external ABI metadata. The renamed
object must preserve raw `.text`, symbol properties and payload sections;
unrenamed predecessor objects must equal their raw outputs byte for byte.
Declared text digests and lengths must match the actual `.text`. The artifact
inventory contains all 21 expected compile products, with neither omissions
nor extra files, and every identity is reread.

The refusal campaign contains 17 record-association and inventory changes.
Its six byte cases change compiler stdout, compiler stderr, renamed machine
text, or export `info`, `other` or `size`. Each uses a private copy of all
compile products. It refreshes the changed artifact digest and, where
applicable, the object and text digests. Rejection therefore depends on the
cross-check being tested. No changed object is executed. The accepted
component and its original report are reread after the campaign.

Because verifier source binding changed, the component was rebuilt and both
execution campaigns were run again in a new directory. Current totals count
only `qualification-r2`; they do not add historical executions or saved
readbacks. Four separate processes then ran the saved verification entry
points. Their commands, stdout, stderr, source identities and report identities
are preserved in `qualification-r2/saved-readback/` inside the current archive.

## Contents and preservation

| File | Contents |
| --- | --- |
| `qualification-r2.tar.xz` | Current component products, host libraries and observations, six guest image pairs and all serial logs, all refusal records and private byte fixtures, four independent saved-readback receipts, all 18 source inputs, frozen component documentation, compiler qualification report and external tool identities |
| `historical-r1.tar.xz` | All original files from `component-r1`, `host-r1`, `host-r2`, `host-r3` and `guest-r1` |
| `summary.json` | Accepted counts, source/object identities, stack bound, archive identities, changed source bindings and historical statuses |
| `archive-readback.json` | Byte equality checks for every archive member and for every extracted current member |

`qualification-r2.tar.xz` has 295 file members and is 76,164 bytes:

```text
335c3e4076dcbb0435deaf54f7113e1953bf9fdfa7e3b2a0bb42ba63467cdbc1
```

`historical-r1.tar.xz` has 167 file members and is 24,412 bytes:

```text
cffeabff8075bc8c072530fe896eccd9f966da16e2ad703bc83a8c125c3e6fc2
```

Each archive includes its member inventory with the original path, byte count
and SHA-256. Every archived file was read back and compared byte for byte with
its source. All 295 current members were also extracted and compared again.
The archives contain regular files only and use fixed ownership and timestamps.

Historical `host-r1` has its original `FAIL` report; the other four historical
reports retain their original `PASS` statuses. They are historical evidence,
not acceptance records for the new verifier. Earlier host qualification also
predates some source-closure recording. No old report or output was rewritten
to make it match the current sources.

## Saved replay in the recorded workspace

From the repository root, with the qualified kernel compiler and recorded
binutils available at their original paths:

```sh
python3 -I -S -B tests/disk_init_syscall_start_build_support.py --verify-only /tmp/heptakernel-a34-syscall-start/qualification-r2/component/report.json
python3 -I -S -B tests/test_disk_init_syscall_start.py --verify-only /tmp/heptakernel-a34-syscall-start/qualification-r2/host/report.json
python3 -I -S -B tests/test_disk_init_syscall_start_guest.py --verify-only /tmp/heptakernel-a34-syscall-start/qualification-r2/guest/report.json
python3 -I -S -B tests/test_disk_init_syscall_start_saved_records.py --verify-only /tmp/heptakernel-a34-syscall-start/qualification-r2/saved-record-refusals/report.json
```

These commands inspect saved evidence and do not invoke the native compiler,
load native host libraries, or boot a guest. The compiler qualification and
tool binaries remain external prerequisites; their identities are preserved
in the archive. Saved records retain their original absolute paths. Archive
readback demonstrates complete byte preservation; automatic relocation of
saved records or execution from an arbitrary extraction directory is not
claimed.

The qualified kernel compiler hash is
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.
The production source hash is
`bc0abb5d0368732de58f56659d5bb1e2b7c357857d243bca24366fada0785321`.
The renamed production object hash is
`567fb94051c415a506363689e82707ef5430a6895f89b17b854454d2004455d3`.

This evidence does not claim default runtime integration, completion of the
larger kernel rewrite, or universal hardware qualification.
