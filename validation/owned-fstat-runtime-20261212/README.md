# Owned-buffer fstat checkpoint

This checkpoint extends the default HIA disk runtime with owned-page output
for syscall 5. It preserves the existing owned read/write route and the legacy
window. The current image contains **73 native objects**. Full Linux acceptance
remains **HOLD**.

The accepted ELF32 image is 2,172,312 bytes, SHA-256
`252e6a49adc881000c5627e14ba90294c4e4fa77e689b3c53bc2cbf2356df625`.
The source-bound build report hashes to
`557bfc2aeb882542657893d50bbe7b3bd47267ce0db3f76564012dce8555326f`.
It binds 298 source inputs, ten unchanged compiler profiles, both metadata
contracts and complete native text in both ELF encodings. Relative to the
previous 72-object image, 71 complete objects are identical; the caller changes
and the existing ordinary fstat provider is added. The image ends at
`0x3e6000`, leaving 102,400 bytes before the DMA reservation. Context and BSS
reservations do not grow.

## Execution on this exact image

| Campaign | Boots | Actual syscalls | Completed returns |
| --- | ---: | ---: | ---: |
| Owned fstat, PC/Q 35 and two workloads | 4 | 140 | 140 |
| Preserved owned read/write, PC/Q 35 and two workloads | 4 | 116 | 116 |
| Legacy process suite | 6 | 150 | 144 |
| Actual mprotect permission faults | 4 | 8 | 8 |
| **Total** | **18** | **414** | **408** |

The six nonreturning calls are expected process exits. All four campaigns pass
without a failed or incomplete guest attempt. The fault campaign delivers four
expected CPL3 page faults with error codes 4/7 and observes four native stop
calls. The owned transport campaigns observe no supervisor page fault.

The focused fstat campaign executes 70 fstat requests:66 owned-page requests and
four legacy requests. It observes 26 successful complete 144-byte records,
eight partial transfers,14 zero-prefix refusals,14 metadata refusals and eight
planner refusals. Four transfers span noncontiguous physical pages. Owned
fstat output copies 3,324 bytes; the preserved read/write campaign copies 26,090
bytes. Complete initial and anonymous physical pages, original registers,
canonical VFS state, retained request/plan roots, VM publication, immutable
image bytes and disks are compared. QMP only reads, stops and quits.

The partial-copy case stages a stat reporting size 133 while the read-only
suffix retains the earlier size 81. A separate read-only destination retains
inode 1 when the new staged record describes inode 2. These distinguish real
prefix preservation from merely returning the expected errno. The process
suite adds 54 legacy fstat requests and 4,320 compared complete stat bytes.

## Contract and independent controls

Fstat obtains metadata before pointer planning. Only private RSI is temporarily
normalized for the unchanged metadata provider; it is restored before planning
or returning an error. Original saved registers and ignored RDX are retained.
The planner receives direction-to-user and count 144. A full transfer returns
zero; a valid partial or zero prefix returns EFAULT after retaining any copied
prefix. No VFS commit runs. The private copied-count suffix and canonical
VFS/descriptor/OFD/cursor state remain unchanged. See the
[complete frame contract](../../docs/native-disk-init-usercopy-frame.md).

The ordinary graph remains within gate 24: nine objects, fifteen records and
six relocations. The nine objects added to the original 64 contribute 190,373
native text bytes and sixteen external call relocations. The VM caller keeps
contract 3 and the owned-buffer caller keeps contract 4. No unified mixed-profile
prelink gate is claimed.

Separate native-caller controls execute 194 host entries and 320 instrumented
imports, comparing 16,718,144 complete root bytes and 74,496 canary bytes. All
imports are nonprivileged doubles; they execute no real VFS owner or physical
transport. The tested caller exactly matches the integrated object.

The ordinary Linux reference observer separately executes 37 raw fstat calls on
its recorded Linux 6.18.64 x86-64 host. It compares 606,208 complete before/after
bytes, preserves original and aliased cursors, and rejects 189 deliberately
corrupted observations. It does not execute HIA or boot the pinned Linux tree.
The pinned source snapshots and Git-blob checks are included under root-review.
Maximal admitted progress is a bounded HIA policy; Linux's general contract
permits a shorter partial prefix.

## Reproduce

Use the ten locked compiler profiles in the
[build guide](../../docs/build.md#build-the-standalone-disk-init-runtime), build
one fresh runtime, then run these targets against that same report and pinned
QEMU binary:

```sh
make test-disk-init-owned-fstat-runtime test-disk-init-usercopy-runtime \
  test-disk-init-process test-disk-init-mprotect-faults
```

Supply the compiler and QEMU variables described in the build guide. Fixture
creation requires mke 2fs, debugfs and e 2fsck. The main CI workflow includes the
new fstat target and its complete artifacts; no remote CI pass is claimed here.
The separate host reference can be reproduced with:

```sh
python3 -B tests/observe_owned_fstat_linux.py --output build/owned-fstat-linux
```

## Complete evidence

Concatenate all seven parts in lexical order:

```sh
cat evidence.tar.xz.part-* > evidence.tar.xz
sha256sum evidence.tar.xz
```

The result is 13,019,280 bytes and hashes to
`cce31eeaced74da449b2d655c81ab648d5cb668ce13d633c487d37b4919a0ef2`.
[archive-receipt.json](archive-receipt.json) binds each part individually.
The archive contains a manifest and regular content-addressed blobs. It
reconstructs 9,401 logical files and 454,037,533 logical bytes from 1,897 unique
blobs containing 308,011,669 bytes. Every blob and declared length was read back
and verified after compression. It contains no archive symlinks or traversal
members.

Logical roots contain the complete native build, caller compilation/controls,
fstat and read/write guest trees, process/fault regressions, Linux observation,
source review and earlier workload-only preparation. A first-fit modeling
correction in preparation predates source freeze and receives no guest credit.
Locked compiler environments are reproduced separately from the build guide;
the preceding read/write capsule retains the three locally reproduced profiles.
Historical absolute paths remain provenance and are not rewritten to imply a
replay on a different machine.

[report.json](report.json) distinguishes each execution scope.
[runtime-verification.json](runtime-verification.json),
[source-and-object-review.json](source-and-object-review.json),
[compiler-review.json](compiler-review.json), and
[regression-receipt.json](regression-receipt.json) retain the independent checks.
The compiler review explicitly includes the IRQ compiler stored under the timer
component as well as the other nine named compiler identities.

General pathname and positional-buffer adoption, supervisor fault recovery,
concurrent mappings, SMP, process creation and full Linux compatibility remain
open. All 17 whole-system gates, 422 complete syscall obligations and 347 source
families remain pending. The [fresh full-closure check](full-closure.json)
records HOLD, and [closure controls](closure-controls.json) reject false
completion declarations. The build receipt deliberately remains BUILT with
runtime_qualified=false; the separate guest receipts establish bounded execution.
