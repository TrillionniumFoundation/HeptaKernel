# Owned preadv2/pwritev2 Linux reference

This checkpoint records **212 authored raw x86-64 syscall controls** on the
locked Linux **7.3.4** kernel, once on QEMU PC and once on Q35. All **424 target
calls** matched the expected return, complete controlled memory, complete file,
shared cursor, and descriptor status observations. The same collector also ran
212 calls on the separately identified host Linux **6.18.64**; those observations
matched too. The complete observation streams are byte-identical after the
446-byte protocol and kernel identity prefix.

The results qualify these selected Linux reference controls. They execute
**zero HIA calls and zero HeptaKernel guests**. `runtime_qualified` remains
`false`, and full Linux acceptance remains **HOLD**. This evidence can support a
comparison with the bounded owned-vector implementation; it does not establish
whole-kernel or arbitrary-filesystem equivalence.

The [checkpoint report](report.json) binds the indexed
[originals](originals.tar.xz), their [file index](original-file-index.json.gz),
and the two source files:

- [Raw collector](../../tests/linux_reference/owned_iovec_v2_init.c)
- [Control authoring and runner](../../tests/linux_owned_iovec_v2_reference.py)

## Exact result and identity

| Item | Result |
| --- | --- |
| Controls per execution | 212: 101 `preadv2(327)`, 111 `pwritev2(328)` |
| Pinned target | Linux 7.3.4, PC and Q35, 424 calls total |
| Separate host observation | Linux 6.18.64, 212 calls |
| Complete table and payload bytes compared | 23,445,504 across all three executions; 15,630,336 in the two pinned executions |
| Descriptor observations | Actual `F_GETFL` before and after each of 636 calls |
| Original files retained | 37, totaling 31,151,742 uncompressed bytes |
| Reviewed repository parent | `128a9cc43aa57d6522d5bf11edc3766a266128a4` |
| Original campaign report SHA-256 | `ac28d4720c73ccd58265db1c4364600cd50f9ba7748d9fab62b077fef2be5596` |
| Original archive SHA-256 | `1cf711d13b29415c7c1747e4576e2649cb6c4c1933667b73e0d4f89257b281f9` |
| Index SHA-256 | `b4e8dcb32a9fb59a0bd3dde2a2497ec8245c44ba676a3a169d77e19b456651fa` |

The kernel image is reused from the already committed
`validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz`, Git blob
`b1a500d98396bc0ca04055c5284c32faa68cc2bc`, archive SHA-256
`6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3`.
The image is not duplicated in this checkpoint. The runner checks its identity
against both the original build report and
[`linux-shmem-reference-lock.json`](../../compatibility/linux-shmem-reference-lock.json):

- `bzImage`: `52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`
- Resolved configuration: `b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8`
- QEMU 10.0.13 binary: `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`

The saved configuration and original kernel build report are included. The
source snapshots bind upstream Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, including both existing
[`preadv_locked`](../../tests/linux_reference/preadv_locked/identity.json) and
[`preadv2_locked`](../../tests/linux_reference/preadv2_locked/identity.json)
identity manifests and their nine source files.

## Selected semantics observed

The runner authors expected outcomes before any probe and derives all expected
memory and file bytes outside the collector. The table below describes controls
actually present in the saved input and observation streams.

| Area | Controls and observations |
| --- | --- |
| Raw argument widths | Only full 64-bit `R10 = 0xffffffffffffffff` selects sequential I/O. A negative value whose low 32 bits are `-1` is still rejected as a negative explicit offset. Positive `0x00000000ffffffff` remains an explicit offset. `R8` is ignored for this x86-64 offset form. Descriptor numbers, vector counts, and `R9` flags use the low 32 bits. |
| Negative offsets | Full-width negative explicit offsets precede descriptor, access-mode, table, count, zero-total, and flags errors. Full-width `-1` follows the sequential descriptor/import path instead. |
| Import | 1,024 descriptors, unaligned tables spanning five pages, read-only tables, descriptor/data aliases, and complete table import before payload access are observed. A signed-negative length in an earlier readable row returns `EINVAL` before a later table-page fault. |
| Address and count order | Bad descriptor/mode precedes import. Invalid low-32 counts precede table access. Table, signed-length, and complete range failures precede flags. An invalid range remains an error even when its length is zero. |
| Zero total | Valid zero-length import bypasses position-plus-total and flags validation, including unknown or conflicting flags. Zero count does not touch an inaccessible table. A negative explicit offset still fails first. |
| Logical length | Full imported totals, including `MAX_RW_COUNT` clamping, are checked against the original selected explicit position or shared cursor before flags and append-at-EOF adjustment. Single-element length clamping and multi-element range admission are distinguished. |
| Flags | HIPRI `1`, DSYNC `2`, SYNC `4`, APPEND `16`, NOAPPEND `32`, and NOSIGNAL `256` are accepted in the selected shmem controls. NOWAIT `8`, ATOMIC `64`, and DONTCACHE `128` return `EOPNOTSUPP` in this reference profile. Unknown bits take precedence over the APPEND/NOAPPEND conflict; that supported conflict takes precedence over unsupported capability bits. |
| Payload and EOF | Flags are checked before inaccessible payloads, and positive-total reads at EOF still validate flags. Accepted flags permit EOF without touching the payload. Partial first and later segments, read-only payloads, skipped zero-length guards, aliases, and short reads at EOF are observed. |
| Position and append | Successful explicit calls leave the shared cursor unchanged. Successful sequential calls advance it by the actual result, using EOF when append applies. Read calls use the selected read position regardless of APPEND/NOAPPEND. Per-call flags leave actual descriptor status flags unchanged. |
| Sparse and partial faults | NOAPPEND can override an `O_APPEND` descriptor for one call. With an initial eight-byte file and admitted position 64, an inaccessible first payload returns `EFAULT` and publishes a 64-byte file while preserving the prior shared cursor and descriptor flags. Sequential APPEND with a cursor of 2 and EOF of 8 retains cursor 2 on the first-byte fault. Successful partial prefixes advance only a sequential cursor. |

Some representative pinned observations are explicit in the raw records:

| Control | Return | Final size | Final shared cursor | Descriptor flags |
| --- | ---: | ---: | ---: | --- |
| Explicit NOAPPEND, `O_APPEND`, position 64, first-byte fault | -14 | 64 | 2 | 33794 before and after |
| Sequential NOAPPEND, `O_APPEND`, cursor 64, first-byte fault | -14 | 64 | 64 | 33794 before and after |
| Sequential APPEND, cursor 2, EOF 8, first-byte fault | -14 | 8 | 2 | 32770 before and after |
| Positive `R10 = 0xffffffff`, APPEND, three-byte write | 3 | 11 | 2 | 32770 before and after |
| Unknown bit plus APPEND/NOAPPEND conflict, flags `0x230` | -95 | 2048 | 37 | 32770 before and after |
| APPEND/NOAPPEND conflict plus NOWAIT, flags `0x38` | -22 | 2048 | 37 | 32770 before and after |

These error values are Linux `EFAULT = 14`, `EINVAL = 22`, and
`EOPNOTSUPP = 95`, returned as negative syscall results.

### Explicit capacity counterexample

One `pwritev2` control is labeled `linux-only-outside-resident-profile`. Linux
shmem accepts a three-byte write at offset 4096, produces a 4099-byte file,
fills the gap with zero bytes, and preserves the explicit call's shared cursor.
This is a deliberate counterexample to treating the bounded resident 4 KiB
write policy as general Linux shmem behavior. It is not a required HIA match.
No successful huge allocation or large sparse file is needed by this campaign.

## What the collector receives and records

The freestanding static C collector receives a header and one 16,504-byte
operation packet per control. Its fifteen 64-bit input words describe the
syscall number, descriptor class, table alignment, raw vector count, initial
cursor, initial file size, open/table flags, table/payload page protections,
raw `R10`, raw `R8`, raw `R9`, descriptor high bits, and populated vector count.
They are followed by storage for 1,024 `(base, length)` pairs. The input packet
contains **no expected return, expected memory, expected file, or expected
cursor**. The initial RAM file and mapping fill bytes are deterministic.

Each call operates on a fresh memfd/shmem file and separately reopened file
description. The collector creates only its own controlled mappings: six table
pages and three payload pages. It protects selected pages to exercise ordinary
ABI admission and partial-copy behavior. It records the syscall's result,
actual shared cursor, actual file size, shmem filesystem magic, actual status
flags before/after, all six table pages, all three payload pages, and every byte
of the resulting file. Observations are taken before closing descriptors or
unmapping memory. Re-enabling the collector's mapping permissions for observation
does not substitute model bytes for observed contents.

The collector's output is a separate eighteen-word observation header followed
by complete memory and file bytes. Host stdout and QEMU's debug port capture
the raw binary stream. The initramfs contains only the collector, operation
input, device/directory entries, and console; it contains no expected-results
file. The driver compares observations after each process completes.

## Provenance and readback

Before any probe, the driver freezes its own source, the C collector, the kernel
lock, both upstream identity manifests, and their nine source files: fourteen
source inputs total. It also records tool identities, compiler flags, static
ELF and unresolved-symbol checks, the exact input, and initramfs. The driver
rereads all source snapshots, original source files, tool bytes, kernel/config/
build-report bytes, collector, input, expectations, and initramfs before marking
the campaign PASS. The original report retains every command and exit status.

`originals.tar.xz` retains all 37 original output files, including full raw
streams, logs, inputs, compiled collector, source snapshots, expectations,
initramfs, kernel configuration, and the kernel build report. The index binds
each member by path, byte count, and SHA-256. It is a compressed archive with no
external raw-output dependency; the already published kernel image remains an
explicit external replay dependency.

The [portable verifier](verify.py) runs no saved executable and does not import
the archived runner. It checks every archive member, reconstructs all expected
memory/file/cursor values, decodes every observation, compares descriptor
flags, validates exact packet serialization and initramfs contents, checks
command/tool references and static ELF headers, and verifies the pinned source
and kernel identity chain. It also compares the two current source files when
`--repository` is supplied:

```sh
python validation/owned-iovec-v2-linux-reference/verify.py --repository .
```

To execute new observations, use an output directory that does not already
exist, supply the same locked kernel build, and specify the qualified QEMU
wrapper and binary explicitly:

```sh
python tests/linux_owned_iovec_v2_reference.py \
  --repository . \
  --kernel-build /absolute/path/to/pinned-linux-reference \
  --qemu /absolute/path/to/run-qemu \
  --qemu-binary /absolute/path/to/qemu-system-x86_64 \
  --output /tmp/owned-iovec-v2-linux-new
```

The kernel-build directory must contain `bzImage`, `config`, and
`reference-build-report.json` matching the committed lock. Each target uses one
vCPU, 128 MiB RAM, TCG, and `qemu64,la57=off`; successful guest completion exits
QEMU with status 33. The separately labeled host observation is allowed to show
version differences on a future replay and does not substitute for the two
pinned target results. This saved checkpoint contains no such differences.

This reference does not cover all flag combinations, other filesystems,
asynchronous I/O, signals, credentials, append-only inodes, concurrent file
mutation, or the full Linux vector ABI. The bounded control set and external
kernel identity are the limits of the claim.
