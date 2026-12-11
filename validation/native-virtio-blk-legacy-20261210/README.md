# Native HIA legacy virtio block I/O evidence

The final ordinary PC/Q35 campaign passes with one identical frozen guest image.
The complete HIA source owns PCI discovery/configuration, legacy transport,
request publication, polling and reclamation. Assembly supplies boot, payload
stimulus and observation. The unchanged `kernel-tlb.v1` compiler produces two
identical native objects with an empty `PATH`.

## Authoritative results

`summary.json` identifies `campaign/report.json` inside `originals.tar.xz` as the
authoritative report. It records two successful guests, 36 completed requests,
24 reads, 12 writes, 3,074 observed native calls and matching returns, 12,288
complete read payload bytes and 131,072 final disk bytes compared. Each disk has
125 unwritten sectors preserved. Poll totals are timing-dependent and are not
extra block I/O credit.

The report's 53 artifact entries, all 11 current source inputs and eight tools
were reread. Root review independently recomputed both whole final disks from
retained initial bytes and reread every archive member against its original.
`artifact-manifest.json` hashes every archived regular file. The report's source
copies preserve the exact compiler, fixture, runner, Make and CI inputs even if
these paths are extended later.

Device-owned used flags and lengths, and the driver's ISR diagnostic, are
carried into structurally checked snapshots. They are not all independently
predetermined values. Legacy used lengths are not completion acceptance inputs.

## Retained history

The archive includes the initial eight-entry source compile, build-only result,
two failed PC initialization attempts, the subsequent 1,024-entry repair compile,
primary QEMU queue/shutdown reviews and final successful campaign. The first
failed report's aggregate `guest_executions=0` is inaccurate: one process was
launched, with zero successful guests. Its original bytes remain unchanged and
the summary explicitly records this discrepancy. The second passive diagnostic
records queue size 1,024, PFN zero, full-u64 `-ENODEV` and FAILED status before
any request. Neither failure receives successful execution credit.

The geometry repair changes 20 decoded immediate constants. All other native
instruction bytes and control flow are unchanged. The pinned emulator assigns
`VIRTQUEUE_MAX_SIZE=1024`; the driver keeps the exact size guard and reserves all
ring storage. QEMU itself is unchanged.

Three original failed workflow logs at prior commit
`dff902874124938c65d8762ab1ec36b92689b61a` are retained only as prior CI context.
They are not runs of this new driver. The earlier dispatcher dedicated workflow
passed; that whole head had 22 successes and three failures. This capsule does
not assert that all project workflows pass.

## Scope

This result covers one resident, exclusive, coherent, identity-mapped queue on
one BSP with interrupts disabled. There is one outstanding 512-byte request at
a time. The 17 fixed-chain reuses per board do not exercise ring-position wrap
or 16-bit index rollover. Flush, crash durability, reset/error recovery, SMP,
interrupt delivery, process-owned VFS, filesystems, general DMA ownership and
default-boot adoption remain open. No complete Linux gate, source family or
syscall obligation is closed. Whole-project acceptance remains **HOLD**.

Reproduction and exact interface are in
[`docs/native-virtio-blk-legacy.md`](../../docs/native-virtio-blk-legacy.md).
This capsule establishes local evidence; remote reproduction is a separate run.
