# Actual pinned Linux iovec reference evidence

The independent Linux 7.3.4 ramfs reference passes the original corpus's 82
interoperable directed cases and 87-call mixed prefix on PC and Q35. The final
campaign retains 169 matching complete observations per board and exit 33.

- `originals-run1.tar.xz`: initial complete two-board original campaign.
- `originals-final.tar.xz`: final complete two-board campaign, imported model source closure and six detected retained-copy integrity controls.
- `report.json.gz`: final report with every original return, file/page hashes, actual FD attributes and full match checks.
- `summary.json`: acceptance boundary, selected original results, omitted cases and archive identities.
- `source-order-binding.json` / `source-order.tar.xz`: exact six pinned Linux source objects, function hashes and checked import/FD/range/clamp ordering.
- `frozen-inputs.json`: model/reference source hashes, image/config/QEMU hashes and pinned syscall table identity.

Each original archive contains the compiled static init ELF, initramfs, raw
input pack, separately retained host expected data, both complete binary guest
streams, both serial streams, exact sources and kernel config/syscall table.
Expected after-state is not passed into the VM. Binary streams include the full
user page, full file slots and all live FD state for every operation.

Backend is initramfs/ramfs, confirmed by actual statfs magic 0x858458f6. Actual
memfd_create returns -38 because this image lacks CONFIG_MEMFD_CREATE and
CONFIG_SHMEM. No memfd/tmpfs equivalence is claimed. Earlier 6.18.64 host evidence
is untouched. All HIA and privilege-profile sources are unchanged. Full Linux
acceptance remains HOLD.
