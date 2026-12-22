# R7 default runtime: exact images and large-directory qualification

R7 built and linked the original **101-object default runtime** from source commit
`a6e3b4835152d4a455bca4ebffd1376014d160bd`, passed its original saved-report
verifier, and passed the unchanged large-directory consumer on **PC and Q35**.
The two actual guest boots completed **132 syscalls and 132 returns**. Both fresh
4 MiB ext2 disks passed fsck; the root directory contains 270 logical blocks,
with the tested `bin` and `vfs` entries at logical blocks 268 and 269.

## Delivered files

`kernel-images.tar.xz` contains the exact linked ELF pair, repository license,
and original identity manifest. `kernel-multiboot.elf` is the 32-bit ELF envelope
actually booted on both boards. `kernel.elf` is the corresponding linked 64-bit
artifact; it was not separately booted. Neither image was rebuilt for delivery.

```sh
sha256sum -c SHA256SUMS
mkdir r7-images
tar -xJf kernel-images.tar.xz -C r7-images
xz -dc large-directory-original-report.json.xz > large-directory-original-report.json
```

The compressed large-directory report is the **complete original report**,
preserved byte for byte. `runtime-completion-original.json` is the exact producer
completion record, including original zero exit statuses, saved verifier output,
and resource observations. `review-index.json` binds the complete runtime report,
all 101 objects, 13 qualified compiler producer roots, 430 producer source
bindings, 554 runtime source files, both boards and raw observation inventories.
The unchanged consumer completed three delegated runtime verification calls;
it does not produce a separate log for each call.

`source-cohort.json` and `source-cohort-inputs.tar.xz` preserve the Git comparison
and original 554-file map. No intervening changed path between the build commit
and recorded publication base intersects that map. This comparison does not
claim another build or guest run on a later main revision.

## Complete evidence archive

The producer retained and fully read back:

`HeptaKernel_Default_Runtime_And_Large_Directory_R7_20261222_66bf.tar.xz`

Its size is **76,298,692 bytes**, SHA-256
`8769cee5b7a7f0a9af36390734bc41fb9828d4aecec008f505a903eb9bf11368`.
It contains 40,025 tar members: 38,304 original regular files, 1,716 directories,
four symlinks and its complete manifest. The original payload is 1,248,346,939
bytes. `full-evidence-manifest.json.xz` preserves that complete manifest and
`full-evidence-readback.json` preserves the producer's full readback. The archive
contains actual ext2 disks, complete observations, source closure, all 101
objects, all 13 original compiler producer roots and captured runtime tools.

The full archive is being transferred for a later Git checkpoint. It is **not
included** in this small image/report checkpoint. The ELF pair needs the
repository's controlled disk fixture and original consumer invocation; it alone
is not an independent replay package or a general Linux installation. Original
absolute report paths and symlink targets are preserved. Exact host dependencies
are inventoried; arbitrary relocation is not verified.

## Qualification boundary

The build and large-directory campaign passed.
`default_large_directory_qualified` is true. `runtime_qualified` and
`full_default_runtime_matrix` remain false; `full_linux_acceptance` remains
`HOLD`. The original 83-target matrix is separate ongoing work. Triple-indirect
guest traversal and general Linux userspace are not qualified by these boots.
R5's 101 object bytes match R7, but R5 remains a failed link run and its old
evidence has not been relabeled. No new compiler, native fixture or guest
executions are counted during publication.
