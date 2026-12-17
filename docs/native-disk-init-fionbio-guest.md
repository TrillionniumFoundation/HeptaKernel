# FIONBIO histories for the explicit106 disk runtime

The new runner compares a frozen106 HIA image with actual Linux using identical
authored histories. The corrected source checkpoint has passed Python
compilation, imports from two explicit source roots, and actual assembly and
linking of all four user programs. This preflight ran zero HIA guests and
zero Linux histories. The full runtime campaign remains required.

## Authored inputs

Each64-byte row contains the syscall number, six raw arguments and an unsigned32
input action. Before each call, including terminal syscall60, the program fills
the copy page and stores the four-byte action at0x600080 and0x40007ffc.
The action is an integer input, never an expected return.

One actual syscall instruction and the original raw-register capture loop are
retained. Each returning call records all160 register bytes and a complete4096
byte copy-page snapshot in a distinct anonymous page. Syscall60 has no
fabricated return.

| History | Input calls | FIONBIO calls | Actual ELF code extent |
| --- | ---: | ---: | ---: |
| shared | 30 | 7 | 3064 bytes |
| legacy | 31 | 18 | 3128 bytes |
| owned | 26 | 12 | 2808 bytes |
| lifetime | 33 | 7 | 3256 bytes |

The shared history checks alias-visible nonblocking flags, preserved append and
CLOEXEC state, cursors, negative/INT_MIN integers and low32 fd/command semantics.
Legacy cases cover readonly and cross-page reads, the last complete integer,
three incomplete ranges, null/noncanonical/high-word pointers and fd precedence.
Owned cases use the actual executable page and the final data-page integer.
Lifetime cases close, replace and reopen descriptors and OFDs to detect stale
nonblocking state.

Running all four histories on PC and Q35 requires240 input calls,232 returns
and88 FIONBIO calls. These are required campaign totals, not completed runtime
results.

## Linux and image binding

FIOREQ01 contains only rows, initial files and the actual4096-byte code page.
The Linux observer maps copy/code/data at the authored addresses and passes
full64 ioctl pointers directly. It records actual returns, all copy pages,
24 final descriptor queries, the readonly neighbour, executable page and
terminal data integer.

The same observer binary and input bytes run under the locked Linux7.3.4 kernel
on the selected board. Only the successful first mmap address may differ;
both actual addresses are retained. All other returns, fixed memory regions,
terminal values and complete final files must match.

The original604-case reference stays at its authentic source root. Its unchanged
public verifier runs in a separate Python process against its original report.
The new helper checks the original module, saved source snapshot, current
same-byte verifier, report and Python identity. It rewrites no original paths.

Before boot, the new runner compares each authored plan against its input file,
the actual linked .text table, and the table bytes inside the booted ELF.
The Linux request must contain those exact bytes and the same executable page.

## Frozen runtime and separate tests

The five new test/reference files may use a distinct source root. Original
runtime modules stay at the frozen runtime root. The runner records the build
report's complete inputs, the fixed AST dependency graph and the original
reference sources at their actual absolute paths, with full-byte snapshots.
New test imports do not redefine the frozen native build's input set.

Independent loader/allocator models predict all six original user frames and
the snapshot frames. Qualification compares full code, stack,16KiB data,
every160-byte return, every copy-page snapshot, canonical9024-byte VFS state,
both files, terminal registers, NONBLOCK cleanup and immutable kernel bytes.
FIONBIO leaves canonical VFS bytes unchanged; actual F_GETFL observations
check shared sidecar effects.

The saved-result verifier repeats all comparisons from original observations
without new guests, including the Linux commands and artifact bindings.

## Running

With both source roots on Python's import path and the original runtime output
namespace mounted at its recorded path:

    python3 -B tests/test_disk_init_fionbio_runtime.py \
      --runtime-report /frozen/source/build/disk-init-runtime/report.json \
      --linux-reference /original/reference/report.json \
      --qemu /pinned/run-qemu --qemu-binary /pinned/qemu-system-x86_64 \
      --output /fresh/fionbio-qualification

    python3 -B tests/test_disk_init_fionbio_runtime.py \
      --verify-only /fresh/fionbio-qualification/report.json

An extra closing parenthesis initially failed actual AST validation before
any program or Linux history ran. The one-character repair and original failure
records are retained. The corrected preflight read back268 source inputs and
assembled all four programs. Whole Linux acceptance remains HOLD; each native,
host, pinned and HIA guest result retains its own execution scope.
