# Bounded owned open/openat checkpoint

This checkpoint qualifies pathname input for `open` and `openat` in the
single-process resident two-file runtime. General pathname handling, general
fault recovery and full Linux acceptance remain **HOLD**.

The reviewed integration parent is `92b2cda94dbbd05ff3800c7ec1d7973e4343bb3e`.
Exact frozen source identities and archived objects bind the tested candidate.
All eight PC/Q35 boots use one 77-object ELF32 image, 2,271,264 bytes, SHA-256
`64b6caf991f07c6c8470537c6b9797b56fc858dd2ee226bd53824f1b33da14e9`.
The retained 64-object runtime is unchanged. Six providers are shared only
through complete object-byte equality, including the original open/openat
owners. The ordinary graph has 17 objects, 27 records and 10 relocations.
The boot stack remains 65,536 bytes with a proved synchronous bound of 20,032.

| Campaign | Boots | Entries / returns | I/O or metadata output bytes | Pathname input bytes |
| --- | ---: | ---: | ---: | ---: |
| Owned open/openat and ensuing read/write | 4 | 112 / 112 | 558 | 2,228 |
| Owned stat/lstat/newfstatat regression | 4 | 122 / 122 | 4,078 | 3,382 |
| Total | 8 | 234 / 234 | 4,636 | 5,610 |

The opening campaign executes 50 owned-path open calls: 26 successes and 24
refusals. Eight owned reads and six writes use the returned descriptors.
Six pathname transfers cross noncontiguous physical frames and sixteen
captures are short. Tests cover truncation, append, independent cursors,
read-only input, PROT_NONE, the initial envelope's final bytes, and descriptor
exhaustion before pathname EFAULT. The metadata regression retains 66
owned-path requests among 70 metadata operations on the same image.

A separate native host campaign passes 270 caller invocations, including 254
entries into the unchanged native open owners, and compares 23,267,520
complete raw-frame/user/context bytes. Physical-copy imports there are
doubles. Transitive sources, tools and native reports are frozen before the
campaign and reread before success is published. Real privileged transfer is
qualified separately by the actual guest boots.

The original build report remains BUILT with runtime_qualified false.
Separate guest reports qualify their executed bounded workloads. Anonymous
owners and file descriptors are released by normal user programs; initial
process frames remain owned. Complete user pages, predicted anonymous pages,
return registers, canonical file state and owner/plan bytes are compared with
independent models. Read-only QMP observation does not mutate guest memory.

## Retained originals

The archive preserves 7,201 files totaling 295,667,719 bytes: complete native
build reports, objects and images; all eight guest memory dumps, programs,
disks, traces and observation reports; source snapshots; and the final native
caller campaign. Compiler/QEMU distributions are external prerequisites
identified by the reports and repository locks. The index maps absolute
execution paths to portable archive members.

Concatenate the six zero-padded originals.tar.xz.part-* files in filename
order. The resulting 10,968,152-byte archive has SHA-256
`a03178b252586269e66b898bd75e44a01a933393489eb907e692089ca614ca4a`.
Every member and each part were read back and checked. The receipt includes
independent part hashes.

```sh
python3 -B validation/owned-open-runtime/verify.py
```

Add `--repo .` only when binding this exact source checkpoint. The script
checks evidence integrity and recorded campaign identity; it executes no
guest. See [the owned-open contract](../../docs/native-disk-init-owned-open.md)
for bounded semantics and native reproduction commands.
