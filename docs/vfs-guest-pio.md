# Native positional I/O through actual CPL3

This checkpoint adds real x86-64 `pread64` (17) and `pwrite64` (18) to the
bounded user-mode I/O composition. The offset is taken from the actual fourth
syscall argument, `R10`, and every return restores that register. The guest
mixes positional operations with ordinary `read`, `write` and `lseek` through
two descriptor aliases, so cursor preservation is observed by later real
operations and not inferred from a return value.

The already-published variable-length sequential I/O fixture remains a separate
43-call target. The positional target selects `HEPTAKERNEL_TEST_GIO_POSITIONAL`
inside the same isolated privilege adapter and runs its own 40-call user image.
It does not modify the earlier one-byte `pread` / `pwrite` interfaces.

## Native execution path

`src/x86_guest_pio_admit.hepta` admits the syscall number, signed offset and
bounded count. It returns the normalized read/write operation or a negative
errno. A negative offset returns `-EINVAL` before descriptor lookup, matching
the actual Linux syscall order. After descriptor admission, the gate checks
the actual count: at most 4096 and no signed overflow of `offset + count`.
For example, `offset = INT64_MAX, count = 0` is admitted, while the same offset
with a nonzero count is refused. The implementation uses subtraction to avoid
constructing an overflowing sum.

The adapter then reuses native `x86_guest_io_admit` to admit the complete
requested user span and `x86_guest_io_copy` to stage the file state and write
input. The existing `vfs_ram_file_pwrite.hepta` subject implements both positional
operations, using its native operation numbers 7 and 8. It runs exclusively on
the private staged file state. No real cursor or data is published by that call.

`src/x86_guest_pio_commit.hepta` validates the result before publication. Its
three-buffer ABI takes an immutable 8296-byte transaction, the real 4120-byte
file state and a user buffer whose length equals the original requested count.

| Offset | Length | Contents |
| --- | ---: | --- |
| 0 | 48 | Operation, count, old generation, old size, old cursor, explicit offset |
| 48 | 4128 | Native reply header and read payload |
| 4176 | 4120 | Complete staged file state |

The preflight checks the complete old header, signed offset/count validity,
expected amount, status, reply cursor/generation and staged header. It compares
all 4096 staged backing bytes, including unchanged tails and zero-filled gaps,
against the real old state and the original user input. Read reply bytes are
independently compared against the real file bytes at the explicit offset.

For `pread`, both the cursor and generation remain unchanged, and the native
commit performs **no stores to real file state**. Only the returned user bytes
are copied, after full validation. The protected-memory test executes a
successful 4096-byte read with the real state read-only. For `pwrite`, the cursor
remains unchanged, size extends only when needed, and a nonempty successful
write increments the generation once. The corresponding protected-memory test
makes the original user input read-only while real state is published.

Zero-length success and EOF perform no stores. A nonempty write at or beyond
the 4096-byte capacity returns the existing RAM policy's `-ENOSPC`. Malformed
reply/state/payload, stale pre-state, or a nonempty write with exhausted
generation returns `-EIO` without publication. Positive `pread` still succeeds
at the maximum generation because it does not advance that generation.

The preconditions remain a single exclusive owner, disjoint buffers, a stable
already-mapped user page and no concurrent mutation of state or input. This is
not a rollback guarantee for hardware faults during final copy, arbitrary user
mapping support, filesystem I/O, SMP synchronization or a full Linux syscall
implementation. `all_target_code_hia` is false and full Linux acceptance is
**HOLD**: the privilege adapter and independent observers remain assembly.

## Actual CPL3 coverage

The 40-call guest sequence verifies:

- Arbitrary in-file positional reads and writes through aliases, followed by
  ordinary reads and writes that prove the shared cursor did not move.
- A positional write beyond EOF, complete zero-gap readback, and partial reads
  whose untouched user-buffer tails are checked in CPL3.
- A partial positional write at capacity, independent readback, and a normal
  read from the preserved shared cursor afterward.
- Complete 4096-byte positional write and readback, followed by an ordinary
  alias read from the original cursor.
- Negative offsets, their precedence over invalid descriptors, signed
  offset-plus-count overflow, zero length at `INT64_MAX`, large-offset EOF,
  read-only access refusal, invalid descriptors and high-half descriptor bits.
- Strict one-page span and 4096-byte count refusals, null zero-count pointers,
  and rejection of a non-user pointer even at zero count.

Every syscall checks its return value, all preserved GPRs, the complete input
argument registers including `R10`, the stack pointer and a stack canary. User
loads verify every expected payload and untouched page region. The final
supervisor observer compares every descriptor row, every byte of all three
final file states, guard words, the live TSS stack and the hardware fault frame.
QEMU's interrupt trace must contain the exact CPL3 `UD2` completion address.

## Independent checks and negative controls

The native model campaign has 280 admission cases, 225 positional transaction
comparisons and seven protected-memory executions. It includes generation
exhaustion, late staged-tail rejection, read-only pread state, read-only pwrite
input, inaccessible user memory at zero/EOF and buffer-end guard pages. Six
independently compiled native mutations must be rejected.

Fifteen images run on both PC and Q35: one positive and fourteen negative,
for 30 actual emulator observations. Eight mutate independently compiled HIA
machine code: wrong pread offset, wrong pwrite offset, changed pwrite cursor,
wrong pread generation, omitted user publication, omitted state publication,
bypassed signed-overflow admission and bypassed user-span tail admission. Six
adapter controls corrupt reply status/payload, staged cursor, old cursor,
the final staged byte, or restored `R10`.

Each negative image must execute its expected CPL3 failure `UD2` after the exact
number of admitted syscalls. Unrelated faults and timeouts fail the gate. Ten
negative classes additionally prove that both the entire real state and the
entire user page remain unchanged before the user observes `-EIO`.

The independent Linux oracle executes 36 matching raw syscalls on private real
descriptors, including `dup2` aliases. For every positional call it reads the
real cursor before and after, compares complete user-page contents and checks
the final file bytes. Linux's real 4096-byte `RLIMIT_FSIZE` reproduces the partial
capacity write, but its final `EFBIG` refusal is explicitly distinguished from
the RAM object's `ENOSPC` and excluded from the matching count. Three stricter
span/count policy cases are also excluded. The process limit and signal
disposition are restored before the report is written.

## Reproduce

```sh
make test-guest-pio-native test-guest-pio \
  HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler" \
  QEMU=qemu-system-x86_64
```

The dedicated `vfs-guest-pio.yml` workflow rebuilds the existing pinned core
compiler and retains reports, objects, images, logs and traces. Every native
object is compiled twice with an empty `PATH` and checked for undefined
symbols. All 28 complete native text sections must remain byte-identical after
symbol renaming, linking and Multiboot wrapping. Every actual `SYSCALL`/return
pair and user `UD2` opcode is checked, and all input/object/image hashes are
rechecked before execution.

Reports use the `build/guest-pio-` prefix. The sequential I/O gate remains
`make test-guest-io-native test-guest-io`; both are included in `make test`.
See `docs/vfs-guest-io.md` for shared admission, descriptor and privilege-frame
contracts. Passing these gates closes the bounded arbitrary positional-I/O
composition gap without changing the remaining full-kernel acceptance boundary.
