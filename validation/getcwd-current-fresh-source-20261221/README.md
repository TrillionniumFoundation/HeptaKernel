# Fresh current102 source build and transport evidence

This archive retains the complete receiving-host source build of the explicit
102-object candidate and its full transport proof. Original reports, paths,
objects, source snapshots and command streams are preserved byte for byte.
Packaging performs byte readback only. It runs no compiler, native oracle,
host objdump decoder or guest.

## Completed native work retained here

The source tree is the ba192dae1d8c6efcc3d361ff3218e30f1fbabec1 revision.
The original fresh-build wrapper recorded an empty final Git status. Its two
actual CLI commands completed successfully: fresh source build and independent
saved-source verification. The linked image preserves all 101 original native
objects in order and appends the owned-getcwd caller as object 102.

The additional transport command and its separate saved-report CLI both
completed with exit 0. That proof recomputes the complete current-image
prerequisite, 29 transport bindings, 25 observer calls and four stack proofs.
Its source inventory contains 596 entries. The union with the source builder's
591 entries is 598 distinct files. Only that exact union is retained from the
live repository; later guest-consumer overlays are not included.

The archive preserves all files in the fresh-build output and transport output,
including full original-native ancestry, raw objects, ELF32/ELF64 images,
snapshots and reports. It also preserves the complete explicit execution
directories and each named durable job's request, runner, standard streams,
exit record and exit witness. The manifest identifies every member and the
exact reports used.

## Failed attempts and scope

Fresh build R1 finished its four producer stages but failed final source-closure
verification because five retained observer fixtures were absent from the
top-level inventory. Its raw failure report, execution streams and durable
terminal evidence remain included. That historical failure is diagnostic
evidence; this package does not claim a complete separate replay closure for
all R1 build outputs.

Source preparation R3 failed on 4514 missing sparse validation paths. The R4
repair established the proper sparse checkout and a clean ba192dae1 source.
Both preparations and the preserved initial Git status are retained.

The first packaging inventory rejected an already explicitly admitted compiler
flags file in its typed-receipt classification. Its exact script, failure and
durable terminal evidence are retained. The second inventory adds the
explicit-file classification and closes all required byte identities. Neither
packaging attempt changes production files or adds native qualification.

No guest execution is part of this source/transport package. Guest, runtime,
default-runtime and unified mixed-profile qualification remain false. Full
Linux acceptance remains HOLD. Ordinary disk-init and owned-getcwd workload
campaigns have separate evidence and acceptance boundaries.

## External compiler and QEMU files

Compiler release payload is supplied by the exact archive:

    HeptaKernel_Qualified_Compilers13_20261221_279157.tar.xz
    bytes: 18824172
    SHA256: fc58a5ef1121a36c8f0a3ceacc1b63bc56719319257e637c578dc6261963fd9d

Its original manifest, path map and receiving-host extraction/readback records
are included as metadata. The required 14192 compiler payload files retain
their precise original archive member names and ROG destination paths.

The fixed QEMU runtime remains bound to:

    owned-getcwd-tools.tar.xz
    bytes: 23392144
    SHA256: 261ce75e17dde96621f08f4438109129a1e91d3a6c0883c0c141eae77bb94d33

The manifest records the complete external archive inventories and an exact
mapping for the 169 fixed runtime files and wrapper. The runtime manifest itself
and its receiving-host migration records are retained as metadata. QEMU is a
dependency for follow-on guest work; the source/transport verifiers here do not
launch QEMU. Tool payload is not copied into this evidence archive.

Six host executables remain external with exact required identities. A
compatible Linux system, the matching Python standard library, host dynamic
loader and binutils/filesystem shared libraries also remain external. This
package is not a self-contained execution environment.

## Byte verification

The archive has only regular files. Evidence paths appear below payload/
followed by the unchanged original absolute path with its leading slash
removed. There is one additional top-level manifest.json member. Do not
extract original absolute paths into an active unrelated working system.

The package may be distributed as ordered binary parts. Reassemble all
parts listed by archive-parts.json, then verify the complete compressed
SHA256 from report.json. Extract only the manifest for standalone byte checking:

    tar -xOf fresh-current102-source-transport-evidence.tar.xz manifest.json > manifest.json
    python3 -I -S -B verify_archive.py \
      --archive fresh-current102-source-transport-evidence.tar.xz \
      --manifest manifest.json \
      --expected-manifest-sha256 SHA_FROM_REPORT \
      --expected-archive-sha256 SHA_FROM_REPORT

Optionally supply both --compilers13 and --qualified-tools to re-read every
member of both external tool archives as well. The verifier checks exact
member sets, ordinary-file type, safe canonical names, bytes, hashes and modes,
and computes the complete uncompressed tar identity. This confirms retained
bytes only; it does not run a kernel acceptance oracle.

## Original saved replay

After restoring the source, artifact and compiler paths in an isolated
compatible filesystem, run the original CLIs in separate Python processes:

    cd /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-source-r2
    /usr/bin/python3 -I -S -B tools/build_disk_init_getcwd_owned_current.py \
      --verify-only /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-r2/report.json
    /usr/bin/python3 -I -S -B tools/check_disk_init_getcwd_owned_current_transport.py \
      --verify-only /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-transport-r1/report.json

The separate interpreters preserve the source builder's strict live dependency
inventory. These commands may execute the pinned host objdump decoder and need
substantial memory. The retained original executions already completed; archive
readback does not count as another execution or another guest qualification.
