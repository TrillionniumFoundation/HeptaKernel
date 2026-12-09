# Actual pinned Linux 7.3.4 positional-vector reference

The original **134 oracle-eligible preadv/pwritev inputs pass on both PC and
Q35**, for 268 actual calls in the unchanged pinned Linux kernel. Every actual
return, complete 4096-byte user page, complete file, original descriptor cursor
and dup-shared cursor matches the independent Python model and the retained
native HIA observations. Removing only the new completion footer produces bytes
identical to the earlier 6.18.64 host reference output.

This is an **initramfs/ramfs regular-file reference**. The original kernel has
CONFIG_SHMEM and CONFIG_MEMFD_CREATE disabled. Both new VMs observe
memfd_create = -38 and RAMFS_MAGIC = 0x858458f6. These observations do not
establish memfd, tmpfs or general filesystem equivalence. The original 40
non-oracle cases remain excluded before execution, including finite-capacity,
private graph and generation boundaries. Full Linux acceptance remains HOLD.

## Independence and original inputs

The new freestanding C PID1 receives the exact original HIAPREQ1 input bytes
from the main standalone qualification, independently regenerated from the
unchanged 174-case corpus and checked byte for byte before boot. The payload
retains all ten original 64-bit argument/setup words, initial file page and
complete user page. It contains no expected result, after-page, after-file,
native output or model state.

The real syscall instruction receives the full R10 offset and R8 witness.
Only logical valid fd0 is translated to the actual private descriptor, preserving
its original high 32 bits; invalid logical descriptors remain invalid. Both
neighboring pages are actually PROT_NONE. A separate observer description
reads the entire ramfs file and proves EOF without moving either subject cursor.

The original native 134 before/after root records are re-read from the published
main archive. Every original request, arena and state matches the regenerated
input, and every native semantic result matches the independent Python graph.
No additional HIA execution is credited for this read-only comparison.

In addition to the original output layout, a separate 168-byte metadata record
retains every original argument, actual FD mapping, seed write/close, initial
seek, both FD flags and both status flags. Versioned headers, exact record counts,
completion footers and EOF checks reject incomplete or appended streams.

## Exact reused kernel and tools

| Input | SHA-256 |
| --- | --- |
| Original network build archive | d39c0daeaf64c4fe236ee94c8c4197437a44b88d86c02486d2202534b39b720c |
| bzImage | 501c81eb614860681bf8156a5aa01ac35390434628c3e2a2548ade9682c4a77b |
| Expanded config | 97bb8e60bea3927ac244bf833ecf8b9d7fbf99f2c9710d8ba49804c1e17f7449 |
| QEMU executable | d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067 |

The archive is the same kernel/config reused by
[pinned-linux-iovec.md](pinned-linux-iovec.md). It binds Linux 7.3.4 commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d and tree
d07c331ebf5acbde9ebf9caea9eac6e33b07ad77. The image is reused unchanged, not
rebuilt or relabeled. Both fresh serial streams report the actual 7.3.4 release.
The existing five pinned positional-vector source files and syscall table are
rehashed independently.

## Actual run and reproduction

Both VM processes exit 33 after completing all 134 records. The ordinary-host
PID1 guard exits 78 before changing files, mappings or I/O permissions. Eight
post-execution retained-copy controls per board detect altered results, either
cursor, file/page bytes, missing/extra data and the R8 metadata witness. These
are checker controls; they are not compiled kernel mutants.

The source and all 71 frozen project inputs are reread after execution. The
raw archive includes the original kernel/config/build receipts, generated init
ELF and initramfs, exact input/host-only expectations, prior native raw roots,
new complete binary observations, serial/stderr, invocation and compiler data.

```sh
python3 -I -S -B tests/test_pinned_linux_preadv.py \
  --reference-archive validation/linux-tcp-peer-20261207/network-build.tar.xz \
  --native-archive validation/native-vfs-preadv-main-20261209/execution-artifacts.tar.xz \
  --qemu /absolute/qemu-launcher \
  --qemu-binary /absolute/qemu-system-x86_64 \
  --output /absolute/fresh-campaign \
  --archive /absolute/fresh-campaign.tar.xz
```

The optional Make fragment is tools/pinned_linux_preadv.mk; it can be selected
with `make -f Makefile -f tools/pinned_linux_preadv.mk test-pinned-linux-preadv`.
The recorded qualification used the explicit Python command above. The archive
is mandatory and is saved on success, mismatch or exception. Timeout is failure.

This first checkpoint covers the 134 directed inputs. A separate identical
3821-byte ELF exec reference is still being implemented; it receives no
execution credit in this checkpoint.

