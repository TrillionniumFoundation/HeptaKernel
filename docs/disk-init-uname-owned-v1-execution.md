# Owned-usercopy uname through the disk-init runtime

The execution entry binds the existing 103-object uname composition to real
CPL3 calls from an ordinary disk `/bin/init`. It uses the complete static
composer and its retained runtime101, ABI, relocation, loaded-byte and stack
checks before booting the selected image. The static composition receipt keeps
its original `LINKED` status and zero execution counters; a separate execution
receipt owns every new guest observation.

## Reproduction

First produce the three inputs required by
`tools/build_disk_init_uname_owned_v1_runtime.py`: a complete runtime101 build,
the deterministic User-view caller build, and the admitted initial-UTS ordinary
graph. The existing `tests/test_guest_native_uname64.py` report supplies the
ordinary owner when its complete qualified campaign is available. The recorded
execution also retains the separately run native owner/frame campaign and its
original graph, compiler streams and observations.

```sh
python3 -I -S -B tools/build_disk_init_uname_owned_v1_runtime.py \
  --baseline-runtime-report /absolute/runtime101/report.json \
  --candidate-report /absolute/uname-caller/report.json \
  --owner-report /absolute/initial-uts/report.json \
  --output /absolute/uname-runtime103

make -f tools/disk_init_uname_owned_runtime_v1.mk test-disk-init-uname-owned-v1 \
  HIA_UNAME_OWNED_RUNTIME_REPORT=/absolute/uname-runtime103/report.json \
  HIA_UNAME_OWNED_OUTPUT=/absolute/new-uname-execution \
  HIA_UNAME_OWNED_REPLAY=/absolute/new-uname-replay \
  QEMU=/absolute/qualified-qemu/run-qemu \
  QEMU_BINARY=/absolute/qualified-qemu/usr/bin/qemu-system-x86_64
```

`HIA_UNAME_OWNED_SOURCE_ROOT` can select the original frozen source checkout
when the runtime's absolute source identities belong to that checkout. Both
campaign modules are recorded separately and copied into the execution's input
snapshot. The selected source checkout, baseline outputs and qualified tools
remain read-only throughout the campaign. Every output directory must be new.

Before and after guest execution, the original QEMU restoration reader checks
the entire locked archive and all 171 restored runtime files, including modes,
the original launcher, binary and shared libraries. The restoration directory
is inferred from the qualified launcher or supplied explicitly as
`HIA_UNAME_OWNED_QEMU_RESTORATION`.

## Workload and observations

Two user programs each issue 22 real syscalls, retain every complete 160-byte
return-register record, and capture eight intermediate output windows. The
416-byte snapshot slot accommodates the entire 390-byte UTS structure and its
surrounding bytes. Programs run on both PC and Q35, with 1 KiB and 4 KiB ext2
blocks and distinct RAM/module conditions. They test initial data and stack
destinations, two-page writes, noncontiguous physical allocation, frame reuse,
read-only pages, unmapped suffixes, and retained legacy-window routing. Native
syscall selection ignores the upper 32 number bits while destination addresses
retain all 64 bits. The x32 selector remains outside the native route.

Before making the relevant anonymous page read-only, the final workload writes
a different byte pattern from user space. A failed or partial uname must retain
that pattern in the rejected suffix. The observer checks intermediate user
snapshots and complete final pages; it does not claim a trace of every internal
kernel read, transient write or per-call kernel state.

Expected physical pages are derived from the actual loader map and an
independent allocator and VM history. They are never inferred from native
allocation replies or the guest page tables. The observer compares all six
initial frames, every anonymous physical frame used by the program, the
canonical file graph, staging and copy plans, the complete final raw frame,
runtime diagnostics, descriptor state, immutable kernel bytes and the disk
snapshot. It also checks that the unused outer context stays unchanged. QMP
reads memory, stops the VM and quits; it does not write guest memory or
registers. The VM pauses in user space after recording its own completion token.

The unchanged ordinary twelve-case runtime matrix executes against the same
103-object image. Separate PC/Q35 runs of the unmodified runtime101 provide a
connection control: all eleven uname requests in the first program must return
full-width `-ENOSYS` with the other register values preserved, and the program
must complete all 22 returns. These controls receive no positive uname credit.

## Saved verification

The Make target runs a separate saved-reader stage after successful execution.
It repeats the complete static image binding and recomputes the loader, VM,
user-buffer and returned-register predictions from the original observations.
It checks source, tool, input-report and artifact identities and refuses altered
qualification counts or default-adoption claims. Its process guard permits the
recorded `nm` and `objdump` readers and the exact isolated Python command for
the original read-only QEMU closure checker. Target compilation, guest execution
and runtime building are disabled. Saved verification adds zero guest boots.
The comparison preserves every JSON value while normalizing integer address
keys to their serialized string representation. Duplicate serialized keys are
rejected. The retained paging observer uses integer keys for physical table
addresses; comparing its raw Python dictionary directly with a JSON readback
would incorrectly reject the same observations.

The reader requires the original absolute source, dependency-report and tool
paths retained in the recorded closure. The evidence archive is not a portable
replacement for those dependencies.

This qualification covers the represented initial UTS identity and exclusive
bounded memory graph. It does not add UTS namespaces, personality-dependent
identity, SMP, general fault recovery or default-runtime adoption. The complete
Linux rewrite remains open. Combining this route with the newer production
memory pipeline requires a subsequent exact-image composition and execution.
