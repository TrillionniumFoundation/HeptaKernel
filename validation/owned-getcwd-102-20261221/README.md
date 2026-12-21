# Retained 102-object owned getcwd evidence

This archive retains an independently reviewed execution of the current callback-dispatch kernel with all 101 original native objects and one appended owned-getcwd caller. The observer changes exactly one bridge call. It does not change or qualify the default runtime, the mixed-profile prelink gate, or full Linux acceptance.

## Observed result

The R2 native link and full current boot/syscall stack checks passed. Four new PC/Q35 workload executions and complete saved replay passed: 102 system calls and returns, 58 getcwd calls, 22 owned positive transfers, 44 native bytes, 8 incomplete-plan refusals, 4 two-segment transfers, 2 physically noncontiguous transfers, 34 errno returns, and 16,320 complete return-register bytes compared. The original 553 source inputs remain unchanged.

The independent review re-read the two images and all 102 raw objects, reconstructed 37 candidate rel32 sites and 19 imports, and bound seven metadata sections. Its guest review bound four full QEMU commands, the 169-file fixed QEMU runtime, 173 QMP requests, and 66 machine dumps before recomputing saved observations.

Boot stack requirement: 65,056 of 65,536 bytes. Syscall stack requirement: 184,048 of 262,144 bytes. The original transitive three-times-plus-4096 safety rule remains in force.

## Contents and scope

Every file in the current four-guest directory is included, together with raw QMP transcripts, CPU/register and memory dumps, normal disk user programs, disk fixtures, native objects, both linked images, command journals, retained source snapshots, negative controls, full original-101 ancestry outputs, original relative Linux reference files, and source needed by the saved verifiers. All archive payload members are regular files. Original absolute paths are preserved after the payload/ prefix; reports are not rewritten or rebased.

Three early inventory attempts incorrectly classified ELF section digests as whole-object digests, or assumed only one aggregate metadata profile. Their failures, original programs, and terminal statuses are retained. The final inventory binds complete file receipts separately from actual named ELF section receipts. These packaging attempts changed no production source, object, image, report, or guest observation.

The first real-image negative-control attempt ended with exit -9. Its exact authoritative terminal record is retained. The cause is unconfirmed. The second negative-control run passed 13 rejection cases. Independent review R1 rejected a tuple/list representation mismatch; R2 used the production oracle's strict canonical JSON comparison and passed. Both review attempts are retained.

Historical link R1 is preserved with its original source snapshot. Its helper revision differs from final R2; do not present R1 as a report verified by the current live helper.

## External tools

Full saved replay needs this evidence archive plus BOTH exact external tool archives described by manifest.json:

* owned-getcwd-tools.tar.xz: the previously retained fixed QEMU runtime and qualified tool files.
* HeptaKernel_Qualified_Compilers13_20261221_279157.tar.xz: all 13 qualified compiler directories.

Their precise byte identities, complete archive member inventories, and union of required tool paths are in the evidence manifest. The archive retains their original full manifests. Compiler migration to another host is not treated as new qualification.

This is a complete raw evidence package with separately pinned tools, not a self-contained execution environment. A compatible Linux host, Python standard library, host dynamic loader and shared libraries used by binutils/filesystem tools remain external requirements. Four historical compatibility-binutils executables required by the original native ancestry are retained in the evidence payload.

## Readback

verify_archive.py verifies every archive member, rejects duplicate, unexpected, missing, nonregular or unsafe member names, checks lengths, SHA-256 and recorded modes, and computes the complete uncompressed tar stream identity. Use the expected manifest and compressed-archive hashes from the separately retained report.json. Supplying --qualified-tools and --compilers13 also verifies both external tool archives and their complete union.

This archive verifier performs no compiler, objdump or guest execution. It verifies retained byte identities, not the kernel oracle.

After restoring the payload to its original absolute paths in an isolated filesystem with the required host environment, run the retained final verifier:

    python3 -I -S -B /home/qq/heptakernel-279157f5dc56/source/tests/disk_init_getcwd_owned_current_guest_support.py --verify-report /home/qq/heptakernel-279157f5dc56/getcwd-current-guest-r1/report.json

That saved verifier recomputes the complete native/current-stack and saved guest proofs. It starts no guest or compiler, but reexecutes the pinned host objdump decoder and can require substantial memory and I/O. The author already completed that full saved replay with exit 0; this archive packaging does not count as another execution.

Bounded owned-getcwd qualification is true. Default-runtime integration, general runtime qualification and unified mixed-profile qualification remain false. Full Linux acceptance remains HOLD.
