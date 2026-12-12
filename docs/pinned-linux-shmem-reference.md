# Pinned Linux shmem exec reference

This reference provides a separate, explicitly configured upstream Linux VM
for bounded shmem and exec observations. The kernel enables SHMEM, TMPFS and
MEMFD_CREATE on the existing pinned Linux source. A freestanding PID1
collector mounts tmpfs, records the actual backing identities, runs a supplied
static ELF in the guest and returns complete file observations to the host.

The ordinary qualification passes on **PC and Q35**: two guest executions,
**12 prefix calls** and **26 recorded workload results**. Each child exits
normally with status zero. The complete 611-byte executable remains unchanged,
and the final 160-byte data file matches the independently expected bytes.
The [retained publication
evidence](../validation/pinned-linux-shmem-reference-20261210/README.md)
contains the strict kernel build and the unfiltered two-board campaign.

This is **Linux reference infrastructure**. It gives no HIA target execution,
Linux-compatibility completion or legacy regression credit by itself. The
[explicit canonical VFS integration](native-vfs-pinned-linux-reference.md)
separately selects this VM for its original executable comparisons. The
[scalar matrix integration](native-linux-reference-matrices.md) also runs the
original positional and sequential error-order cases under this fixed profile.
Full Linux acceptance remains **HOLD**.

## Separate source and configuration identity

[`tools/build_linux_shmem_reference.py`](../tools/build_linux_shmem_reference.py)
requires the exact source identity already named by
[`compatibility/linux-source-lock.json`](../compatibility/linux-source-lock.json):

| Identity | Pinned value |
| --- | --- |
| Linux release | `7.3.4` |
| Commit | `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` |
| Tree | `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77` |
| Annotated tag object | `8310b43a724c54668eeaa6860234078a7886915a` |

The builder checks a clean checkout before and after compilation. It retains
the recursive tree listing, covering 96,081 tracked entries, and binds its
SHA-256 to the build identity. Compilation uses a fresh output directory and
leaves the source checkout and old network build separate.

The old network configuration has SHMEM and MEMFD_CREATE disabled. The new
[`shmem_exec.config`](../tests/linux_reference/shmem_exec.config) requests only:

```text
CONFIG_SHMEM=y
CONFIG_TMPFS=y
CONFIG_MEMFD_CREATE=y
```

After `olddefconfig`, the complete resolved difference contains eight symbols.
The three requested options are enabled. Four newly visible TMPFS options
remain disabled: INODE64, POSIX_ACL, QUOTA and XATTR. The remaining difference
is the compiler version text changing from the `gcc` alias to its resolved
`x86_64-linux-gnu-gcc-14` name. Existing network configuration values are
preserved. The complete original and resolved configurations and their diff
are retained; the three-line fragment alone is not the resolved configuration.

| Artifact | SHA-256 |
| --- | --- |
| Original network `.config` | `97bb8e60bea3927ac244bf833ecf8b9d7fbf99f2c9710d8ba49804c1e17f7449` |
| Original network `bzImage` | `501c81eb614860681bf8156a5aa01ac35390434628c3e2a2548ade9682c4a77b` |
| Resolved shmem `.config` | `b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8` |
| Shmem `bzImage`, 1,889,280 bytes | `52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88` |

The old network configuration and image are checked against their original
hashes before and after the new build. Independent review also reread those
old artifacts without a mismatch. This establishes artifact preservation; it
does not claim a new execution of the old network campaign.

## Build reproducibility and retained evidence

The build uses extracted, task-local dependencies with an acquisition receipt;
it installs no host packages. It records 16 tool identities, including the
resolved compiler and linker, compiler helpers and build utilities. It records
the extracted dependency files and rereads those inputs after compilation.

Locale and timezone are fixed. SOURCE_DATE_EPOCH and the build timestamp come
from the pinned commit epoch. KBUILD user, host and version are fixed, and
LOCALVERSION is empty. The resulting kernel release must be exactly `7.3.4`.
These fields are explicit reproduction inputs rather than timestamps inferred
from the machine running the qualification.

The first successful build produced the proposed lock. A fresh strict build
in `linux-reference-shmem-build-final2` subsequently matched that lock. Its
`.config`, `bzImage` and proposed lock are directly byte-identical to the
first successful outputs. An intervening `final1` build returned a recursive
make error; its failed receipt and separate diagnostic resume remain
unqualified historical evidence. They are not substituted for the fresh
strict build.

The published
[`linux-shmem-reference-lock.json`](../compatibility/linux-shmem-reference-lock.json)
pins the image, configuration, source identity, compiler and linker. It
explicitly says `reference_only: true` and `runtime_qualification: false`:
this lock describes a kernel build. Runtime qualification is recorded by the
separate positive campaign below.

The strict build retains a closed set of 15 artifacts: the image, resolved
configuration, kernel release, proposed lock, tracked-source listing,
original/requested/resolved configuration evidence, configuration diff,
dependency receipt and both commands' stdout/stderr. Each has a relative
path, byte count and SHA-256. `validate_reference()` requires the exact set,
rereads every member, checks the copied evidence against its corresponding
source/configuration identity, and ties compiler/linker identities to the
lock. A runtime reference requires `published_lock_matched: true`; a historical
candidate receipt is insufficient.

Validation consumes the retained build receipt and actual image/configuration.
It does not reexecute the historical compiler or inspect the historical host.
Independent review reread all 15 retained artifacts, three recorded source
inputs and 16 recorded tool binaries for the local strict build without a
mismatch.

## Collector, inputs and actual observations

[`tests/linux_reference/shmem_exec_init.c`](../tests/linux_reference/shmem_exec_init.c)
is a freestanding PID1 collector. Its ordinary-host entry guard exits with
status 78 before filesystem changes, process creation or port I/O. That guard
is checked separately. The supplied workload ELF executes only in the Linux
guest.

The collector mounts a dedicated tmpfs at `/work`, mounts proc, creates and
closes a memfd, and records `statfs`/`fstatfs` data. It seeds `alpha` with the
supplied ELF and `beta` with the input data, records their initial inode
identities and closes both seed writers before forking. The closed-writer
observations and the tmpfs/memfd type `0x01021994` are checked explicitly.
The two qualified runs observe that type for the mounted working filesystem,
the memfd, both final files and the root filesystem.

[`tests/linux_shmem_exec_reference.py`](../tests/linux_shmem_exec_reference.py)
serializes a bounded input protocol: at most 64 operations, at most 4,096
payload bytes per operation, a closed operation enum and fixed named-file
tokens. The expected-result field from a caller's tuple is deliberately
omitted. Neither the prefix input nor the supplied ordinary program contains
expected workload results or comparison logic.

The child closes descriptors 0 through 63 before executing the prefix. A
separate CLOEXEC report pipe has a descriptor at least 64; this qualification
observes and requires exactly 64. Each prefix observation records the actual
syscall result and the status, CLOEXEC bit and cursor observations for
descriptors 0 through 7. Optional `pread` snapshots use caller-selected
existing descriptors without moving their cursors. The current qualification
selects only beta's FD 1.

After prefix completion, the child executes `alpha` with `argv=['alpha']` and
an empty environment. The collector preserves the actual raw `wait4` status,
any returned exec error, complete final alpha/beta bytes and final inode and
filesystem identities. Collector completion is distinct from child success.
The host qualifier checks normal child exit, zero exit status, no returned
exec error and every expected observation.

The VM profile is explicit: one CPU, 128 MiB, TCG, `qemu64,la57=off`, and a
kernel command line containing `no5lvl`. Guest CPUID records show 48 virtual
address bits and no LA57 capability; the guest command line is checked.
These are fixed reference inputs and guest observations. No host address
discovery or adaptive address-boundary classification is performed.

## Ordinary positive qualification

[`tests/test_linux_shmem_exec_reference.py`](../tests/test_linux_shmem_exec_reference.py)
builds a 611-byte freestanding ELF with an RX code page and two owned,
zero-filled RW pages. Its instruction stream records actual file and
descriptor syscall results in that mapped memory. It publishes those bytes
through ordinary writes to beta and exits zero. It has no comparisons against
expected values.

Each board runs the same six-call prefix:

| Step | Operation | Actual expected result and state |
| --- | --- | --- |
| 1 | Open beta read/write | FD 0, cursor 0 |
| 2 | Duplicate FD 0 | FD 1, same open-file description |
| 3 | Set CLOEXEC on FD 0 | Success; FD 1's descriptor flag remains clear |
| 4 | Seek FD 1 to byte 2 | Both aliases observe cursor 2 |
| 5 | Get FD 0 descriptor flags | CLOEXEC set |
| 6 | Get FD 1 descriptor flags | CLOEXEC clear |

The complete pre-exec beta snapshot through FD 1 is `UVWXYZ`, followed by
zero padding in the observation buffer. The pread leaves the shared cursor
at 2. After exec, FD 0 and report FD 64 are closed, while FD 1 survives with
that cursor. The program reads `WX`, observes cursor 4, writes `ok`, and
observes cursor 6. It closes its complete descriptor range, reopens beta as
FD 0, reads `UVWXok`, and records the result and cursor. Closed-descriptor
queries return the ordinary `-EBADF` results expected from this lifecycle;
there are no malformed-pointer or fault workloads.

The 13 recorded post-exec results per guest are:

```text
-9, 0, -9, 2, 2, 4, 2, 6, 0, 0, 6, 6, 144
```

The final value is the byte count from publishing the 144-byte observation
payload at file offset 16. The host compares the complete final beta:
`UVWXok`, the zero-filled gap and every payload byte, for a total of 160
bytes. It also compares all 611 alpha bytes against the original supplied
ELF. Inode identity, file size and modes are observed before and after.

The authoritative campaign directory is
`build/linux-shmem-exec-reference-dev1`. Its receipt is unfiltered and has
`full_campaign: true`; the directory name does not denote a filtered run.
Both PC and Q35 pass with child exit zero. Totals are two guests, 12 prefix
calls and 26 recorded workload results. These counts describe selected
observations, not every syscall executed by the collector or workload.
Each run emits a 9,880-byte prefix stream and a 14,171-byte complete record.

## Runtime input binding and receipts

Before QEMU starts, the runner freezes all 13 prepared input files, including
the input ELF, beta, serialized prefix, compiled collector, initramfs and
copied source evidence. After execution it rereads those identities and
directly compares the original input bytes and the recorded collector and
initramfs hashes. It validates the strict kernel receipt both before and after
the run. The final record, stdout/stderr and complete file observations are
also retained.

The campaign rereads six source inputs, seven subject-build tool identities
and 52 artifacts. Each board's runner additionally binds six tools, 13
prepared input identities and 18 retained artifacts. Independent review
reread those sets with zero mismatches. Both boards used the same collector,
input ELF and initramfs bytes. All expected-result comparisons remain in the
host qualifier.

| Receipt or executable | SHA-256 |
| --- | --- |
| Strict kernel `reference-build-report.json` | `1839a4adf9e613fd24e77a82260ee391a62c071dbd81d6b48acddc82529bc7ca` |
| Ordinary campaign `report.json` | `51bdccd8e24f8f4e0940dd21d6bf5786dda8e4d7b7444b46ed62dcc2e25d5890` |
| PC reference report | `8a15f6cff1e5f12b4c99e58c17207a67505901df789afa3e4cf2c44a16546ede` |
| Q35 reference report | `8cc2514f64bc872f957ae93f2866caeb9fdad6357d59baf592faf08b782e3774` |
| Supplied 611-byte ELF | `564512205b8c3c4316e52faef3a566b3b0da6201a58998de58e26f13d41b1724` |

## Reproduce

The builder requires the pinned clean source checkout, the extracted build
dependencies and their receipt, and the unchanged old network build. It
does not fetch those inputs or install packages. The strict successful build
used:

```sh
python3 -B tools/build_linux_shmem_reference.py \
  --linux-root .toolchain/linux-reference-shmem-source \
  --dependencies-root .toolchain/linux-reference-shmem-deps \
  --dependencies-receipt .toolchain/linux-reference-shmem-acquisition/dependencies-receipt.json \
  --base-build .toolchain/reference-network/network-build \
  --output .toolchain/linux-reference-shmem-build-final2 \
  --jobs 2
```

The absence of `--candidate` requires the rebuilt result to match the published
lock. Choose a fresh output directory when retaining an earlier build.

The unfiltered ordinary runtime qualification used:

```sh
python3 -B tests/test_linux_shmem_exec_reference.py \
  --kernel-build .toolchain/linux-reference-shmem-build-final2 \
  --kernel .toolchain/linux-reference-shmem-build-final2/arch/x86/boot/bzImage \
  --qemu .toolchain/bin/qemu-system-x86_64 \
  --qemu-binary .toolchain/qemu-root/usr/bin/qemu-system-x86_64 \
  --output build/linux-shmem-exec-reference-dev1
```

Use a fresh runtime output directory as well. The Make target
`test-pinned-linux-shmem-exec` selects these inputs through
`LINUX_SHMEM_REFERENCE_BUILD`, `LINUX_SHMEM_REFERENCE_KERNEL`,
`LINUX_SHMEM_REFERENCE_OUTPUT`, `QEMU` and `QEMU_BINARY`. The kernel variable
defaults to `arch/x86/boot/bzImage` inside the selected build directory.

The dedicated `pinned-linux-shmem-reference.yml` workflow extracts the retained
`kernel-build.tar.xz` from the publication evidence, validates its 15 build
artifacts and report against the current lock, compiles the collector and
ordinary workload, and runs both boards. **CI validates a retained kernel
build; it does not perform a fresh kernel rebuild.** No observed CI outcome
is inferred from the local campaign.

## Remaining reference integration

The runner can transport raw syscall numbers and caller-selected pre-exec FD
snapshots, but this campaign uses high32 zero and only the beta FD 1 snapshot.
It gives no runtime qualification to high32 variants or future FD 6/FD 2
legacy comparisons. No legacy payload, old 37-call prefix, host address probe,
guard mutation or fault matrix was executed here.

Existing host wrappers must still be explicitly connected to this pinned
reference and their unchanged expectations compared in separately qualified
work. Until then, the old host mismatch and legacy regression obligations
remain open. The Linux reference kernel and its C/assembly collector are not
linked into the HIA target, and this publication changes no HIA target gate or
default kernel boot path.
