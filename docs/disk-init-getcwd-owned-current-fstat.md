# Owned-fstat on the explicit current102 image

This consumer connects the original four owned-fstat workloads to an actual
102-object current image. It keeps the original program generator, case runner,
frame dumper, predictions and complete memory oracle unchanged. It receives the
current image and transport reports explicitly, and verifies both before a guest
starts. It uses the distinct current observer view and creates no legacy runtime
report or artificial native ancestor.

## Native ancestry and loaded bytes

The complete original current-image and transport gates remain prerequisites.
The additional fstat binding reads the actual retained 101-object native report
from the image's original-input receipt. It checks the original 64-object VM
ancestor, unchanged first 101 objects, the retained caller at index 75 and the
active owned-getcwd caller at index 101. Both callers must import the same
retained native_vfs_fstat provider with its exact existing typed contract.

Both ELF64 and ELF32 images are checked against the complete text, exports and
relocations of these three objects. Each actual rel32 fstat operand must resolve
to the same retained provider. The original native reports and source identities
remain separate from the observer view.

## Four ordinary workloads

The fixed cases are PC/Q35 crossed with the two original programs. Variant A
uses 64 MiB, a 1 KiB ext2 block size and 36 syscalls. Variant B uses 32 MiB, a
4 KiB block size, a 1 KiB boot module and 34 syscalls. The unchanged independent
oracle checks the full stat records, guarded destinations, partial copies,
permission refusals, independently predicted physical pages, complete returned
registers and retained state.

The expected cohort totals are 140 syscalls and returns, 70 fstat calls,
66 owned-fstat calls, 3,324 copied bytes, eight partial transfers and 22,400
bytes of complete return-register observations. These are acceptance thresholds;
only a completed actual run and saved replay provide execution evidence.
There are no getcwd calls in this program.

```sh
make test-disk-init-getcwd-owned-current-fstat \
  DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT=/absolute/cache/image-report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT=/absolute/cache/transport-report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_FSTAT_OUTPUT=/absolute/new-fstat-output \
  QEMU=/absolute/qualified/run-qemu \
  QEMU_BINARY=/absolute/qualified/usr/bin/qemu-system-x86_64
```

The original runner retains its 300-second per-case limit. The outer job must
also allow the complete prerequisite and final input verification. Every actual
QEMU argument, program-tool command, QMP request/response, early allocation
input, final dump and CPU/PIC snapshot is bound to the corresponding case.
Anonymous-page predictions use the independent allocator model. Preparation
attempts and completed case results are recorded separately.

## Saved replay

```sh
make verify-disk-init-getcwd-owned-current-fstat \
  DISK_INIT_GETCWD_OWNED_CURRENT_FSTAT_REPORT=/absolute/new-fstat-output/report.json
```

Saved verification reexecutes the complete input verifiers and original memory
oracle in temporary directories, compares the complete expected-call and
expected-memory outputs, and rereads the full artifact inventory. It adds no
guest execution. Offline CI uses synthetic boundary fixtures and isolated CLI
checks; those tests do not qualify native code or guests. Default runtime,
general Linux compatibility, scheduling and owned-getcwd behavior retain their
separate acceptance requirements.
