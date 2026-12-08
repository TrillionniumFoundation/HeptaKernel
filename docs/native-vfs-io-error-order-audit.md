# Sequential I/O numeric-address and cursor-order audit

The 9024-byte sequential `read`/`write` entry published at
`66d98a4922b75d3fe2e077b8fe4280809dfd7b36` has two confirmed compatibility gaps.
This record preserves failing observations and a repair design. It is not a
qualification result or evidence that the repair has run in a guest. Full Linux
acceptance remains **HOLD**.

The subsequent [sequential v2 qualification](native-vfs-exec-io-v2-syscalls.md)
repairs these two errors and replays all 76 inputs through real Linux and the
new native owner with zero disagreements. This audit and its archived original
source, object and failing results remain unchanged historical evidence.

## Reproduced production behavior

`tests/audit_vfs_io_error_order.py` compiled the unmodified production HIA with
the locked compiler, linked and executed the actual native object, and compared
76 calls with real raw Linux `read`/`write` calls. The object's 59,091 text bytes
have SHA-256
`aa7e1f6925ac477fcf978b6432ab24dc0dae05865093d7883e9266776f4f6917`,
identical to the previously published entry. The execution host reports Linux
`6.18.64`; the pinned Linux 7.3.4 source reviewed below is a separate source
reference, not the kernel executed by this experiment.

The report contains **24 disagreements in 76 actual Linux I/O comparisons**.
Another 24 native calls inspect the existing internal-state error contract;
there are **100 native calls in total**. Internal malformed states have no Linux
syscall counterpart and are not counted as Linux comparisons.

Let `T = 0x7ffffffff000 = 2^47 - 4096` and `M = 2^63 - 1`.

| Selected input, valid readable/writable FD | Published HIA | Actual Linux | Cause |
| --- | ---: | ---: | --- |
| `NULL` or address 1, count 1, shared cursor `M` | EFAULT | EINVAL | Mapped-window refusal occurs before signed-position overflow |
| `NULL` or address 1, count 4096, cursor `M - 4095` | EFAULT | EINVAL | Same ordering error with a full-page count |
| Address `T + 1` or `2^47 - 1`, count 0 | 0 | EFAULT | Old zero-count predicate admits the reserved top page |
| Address `T + 1`, count 0, cursor `M` | 0 | EFAULT | The same numeric-boundary defect also occurs at the maximum cursor |
| Address `UINT64_MAX`, count 1, cursor `M` | EFAULT | EFAULT | Numeric address refusal must still precede cursor overflow |
| Valid mapped address, count 1, cursor `M` | EINVAL | EINVAL | Existing headroom arithmetic is already correct after admission |
| `NULL`, count 0, cursor `M` | 0 | 0 | An empty transfer does not overflow or access user bytes |

The 16 overflow/address disagreements include both read and write, append
enabled/disabled, and the two positive counts above. Four zero-count top-page
disagreements and four maximum-cursor zero-count disagreements account for the
remaining eight. Wrong-mode and invalid-FD probes continue to return EBADF first.
O_APPEND does not make the original shared cursor's overflowing
`cursor + requested_count` acceptable to Linux's earlier `rw_verify_area`.

Every selected native call leaves the complete 9024-byte state and 4096-byte
user window unchanged. The report also checks the actual Linux file bytes,
user bytes and cursor through an independent FD alias. These observations
establish errors in return-value precedence, not unexpected publication.

Artifacts are in
`validation/native-vfs-io-error-order-20261208/`. `report.json` retains the exact
saved frames, input/output hashes and each observed result. `originals.tar.xz`
retains the compiled object, shared object, report and source/harness inputs;
`MANIFEST.json` records their identities. The diagnostic intentionally exits 1
when these differences are found and is tied to the old native-text identity.
Run it against this audit's pre-repair source snapshot, with a fresh output
directory:

```sh
python3 -I -S -B tests/audit_vfs_io_error_order.py \
  --compiler /absolute/path/to/locked/native-compiler \
  --output build/io-order-audit-reproduction
```

## Pinned source basis

The source reference is Linux 7.3.4, exact commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The machine-readable source manifest
records every reviewed file's immutable URL and Git blob identity.

[`fs/read_write.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/read_write.c)
places FD/mode admission before numeric `access_ok`, then `rw_verify_area`, then
the file implementation and any user copying. `rw_verify_area` rejects signed
position/count overflow before copying. `ksys_read` and `ksys_write` carry the
OFD position into this sequence and publish the resulting position only after a
nonnegative result. Relevant functions are `vfs_read`, `vfs_write`,
`rw_verify_area`, `ksys_read` and `ksys_write`.

[`arch/x86/include/asm/uaccess_64.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/uaccess_64.h)
checks the end address and unsigned wraparound for a dynamic size. The
compile-time-small-size optimization checks only the start; it does not justify
ignoring the dynamic syscall count. Numeric admission can accept `NULL`; it does
not establish a mapping or access permissions.

[`arch/x86/kernel/cpu/common.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/cpu/common.c)
initializes `USER_PTR_MAX` from `TASK_SIZE_MAX` before fixing its runtime
constant. The prospective LAM expansion is commented out in this pin.
[`arch/x86/include/asm/page_64.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/page_64.h)
selects `2^47 - PAGE_SIZE` or `2^56 - PAGE_SIZE` for the four/five-level address
space. Therefore the selected fixed 48-bit HeptaKernel profile must explicitly
use `T`, not an assumed limit based on the execution host or `2^47` itself. Its
numeric predicate is `address <= T && count <= T - address`. This preserves both
the end-inclusive comparison and unsigned-overflow rejection. LA57 and pointer
tagging remain outside this profile.

## Repair design and contract change

The old entry calls the whole fixed-window admission helper before canonical
graph and execution-pin validation. Its existing `io_decide` already checks
signed cursor headroom, but only after that admission. Moving the whole window
check cannot represent Linux's separate numeric-admission and copy stages.
Moving `io_decide` earlier would be unsafe because it also publishes transfers.
The addressed FD check does not validate the complete graph and does not alone
make following an OFD identity safe.

The proposed v2 entry has this explicit sequence:

1. Exact view shapes and full syscall number.
2. Addressed FD shape, low-32-bit FD routing and mode permission.
3. A pure numeric address/count predicate with the fixed `T` above.
4. The existing profile's `count <= 4096` bound.
5. Full canonical graph validation, then pin identity and the complete active
   writer invariant.
6. A new read-only cursor-headroom helper, called only after full validation.
7. The unchanged mapped-window admission helper.
8. The unchanged `io_decide`/publication closure.

The count cap in step 4 is a **bounded-profile policy**, not Linux's numeric
`access_ok` or general `MAX_RW_COUNT` behavior. Numeric refusal precedes that cap.
Neither new helper writes user/state bytes. The existing closure is retained,
including its headroom check immediately before transfer-size decisions.

For valid canonical states this corrects the two confirmed Linux-facing gaps.
The order of malformed internal-state failures intentionally changes: a
numerically valid unmapped address combined with an invalid graph/pin or an
active writer now returns EIO before the mapped-window EFAULT. A numerically
invalid address still returns EFAULT before reading the full graph or pin.
Examples from the retained baseline are bad pin magic, an active writable pin,
an OFD refcount mismatch, and an out-of-range FD-to-OFD identity combined with
`NULL`, count 1 and cursor `M`. All formerly returned EFAULT; the v2 contract must
return EIO without reading a cursor through an unvalidated graph. A malformed
addressed FD row is still rejected at the earlier addressed-row stage.

The host qualification must explicitly adopt this contract, exercise these
crossed failures and protected-memory boundaries, and retain normal-return
controls that would detect reversing the two gates or bypassing cursor
preflight. Prior host and guest evidence remains evidence only for its recorded
source. Updating the sequential source requires separate guest requalification
and regeneration/requalification of any PIO source that embeds its closure.
This audit neither credits those follow-up runs nor changes the old 8992-byte
entry or the independent `guest_io_admit` source.
