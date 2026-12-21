# Current102 owned-fstat R2 evidence and R1 history

This package preserves the complete R2 owned-buffer fstat cohort, its successful
independent saved replay, and the complete earlier R1 failure evidence. Original
reports, program ELFs, disks, actual argv, QMP journals and responses, physical
memory dumps, full register records and expected-oracle artifacts are retained
byte for byte. Original report paths are preserved.

R2 completed four PC/Q35 A/B boots with 140 syscalls and completed returns.
It exercised 70 fstat calls: 66 owned and four legacy, 26 successful calls,
eight partial transfers, 14 zero-prefix refusals, 14 metadata refusals and
eight planner refusals. Native copied bytes total 3,324; four transfers use
noncontiguous two-segment copies. The original oracle compared 22,400 return
register bytes. The separate saved CLI completed four unchanged full oracle
replays and preserved the report identity:

    fresh-getcwd102-rog-owned-fstat-r2/report.json
    bytes: 9737216
    SHA256: 90c1c6f0e8a91a10204af3ca638c370a601925b61172eb2cc3ce939c933ea406

The bounded owned-fstat qualification applies to R2's four cases. getcwd calls
remain zero; runtime integration, default-runtime integration and full Linux
acceptance remain false/false/HOLD. Packaging executes zero compiler, native
semantic oracle, fstat semantic oracle or guest commands.

## Preserved R1 failure

R1's original top report remains FAIL, 8,526,154 bytes, with SHA256:

    c04e69d01b3abb05f9972a00e6f002ee1ee0bffa69a220203938493995b58d0e

Its two PC guests completed the original case oracle and returned QEMU exit 0.
The new consumer's second journal binding then raised a TypeError because it
treated a loader module (start,end) tuple as a dictionary. R1 has two recorded
case attempts and only one completed new case binding. Its complete 948-file
output directory, failure traceback and durable failed exit are retained.
Those two historical boots are recorded separately from the qualified R2 cohort.

## Explicit old and corrected source identities

Both runs captured 606 exact source inputs. The correction changed two files;
604 source identities stayed unchanged. The union therefore contains 608
distinct (original path, bytes, SHA256) identities. The original native
591-file source contract and three ordinary observer helpers stayed unchanged.

The manifest has explicit r1/r2 source domains, logical original paths,
snapshot identities and archive members. R1 sources resolve to its original
inputs/source snapshot. All three prior observer files are also retained under
current102-fstat-source-overlay-r2/prior-source. R2 sources resolve to its
snapshot and the corrected current source files. The two changed files have
the same logical absolute paths across runs and retain distinct versioned
identities. No older receipt is declared to match a changed current file.

Both initial and correction overlay audits remain intact. The correction audit
pins the original failed report, records the 606-source check before the update,
preserves three prior files and records the 604 unchanged-source check after
updating two files. Native source revision is
ba192dae1d8c6efcc3d361ff3218e30f1fbabec1. The original consumer was published at
bff40dd3c4f4649ab2572162b80adaf0b923d2c4; corrected consumer revision is
e3ee1ee9faaed010115d70f76ff325f65a6cdc08.

The three complete original durable job directories and their authoritative
terminal API receipts are included:

    R1 actual failure: 1a29a509dda-d253-5b76  exit 1
    R2 actual cohort:  1a29a5e3391-d253-5c78  exit 0
    R2 saved replay:   1a29a65224a-d253-5d13  exit 0

Each includes request argv/environment, runner, full stdout/stderr, exit record
and exit witness. R1 remains failed historical evidence; only R2 claims a
completed saved qualification.

## External native and tool archives

All native/source/transport dependencies resolve through the sealed archive:

    fresh-current102-source-transport-evidence.tar.xz
    bytes: 18590916
    SHA256: c3c87afe2dde9638f4d7ed74dcb62c50b314b77934fc4ffd56375c25080ce71a

Its complete original manifest is included:

    bytes: 45115738
    SHA256: 572314321d60f5fdd29112eb905c8ba63c3a834c464ca45e14f35de77dfdf29d

The complete 102-object native image, unchanged 101-object ancestry, full
transport proof, 29 bindings and four stack proofs retain their external
archive member identities. Native payload is supplied by that sealed archive.

The two existing tool archives remain pinned:

    HeptaKernel_Qualified_Compilers13_20261221_279157.tar.xz
    bytes: 18824172
    SHA256: fc58a5ef1121a36c8f0a3ceacc1b63bc56719319257e637c578dc6261963fd9d

    owned-getcwd-tools.tar.xz
    bytes: 23392144
    SHA256: 261ce75e17dde96621f08f4438109129a1e91d3a6c0883c0c141eae77bb94d33

Both complete member manifests and exact destination mappings are preserved in
the full fresh manifest. Original compiler manifest/path-map and fixed QEMU
runtime manifest are included separately as metadata. The 169 QEMU runtime
files and reviewed wrapper retain the actual execution identities. Tool
payload is supplied by the existing archives.

Nine ordinary/inherited host executable identities remain external. Semantic
replay requires a compatible Linux system, matching Python standard library,
dynamic loader and binutils/e2fsprogs shared libraries. This package is retained
evidence with explicit dependencies and is not a self-contained environment.

## Byte verification and publication slices

Keep verify_archive.py beside fresh_archive_byte_verifier.py. Run:

    python3 -I -S -B verify_archive.py \
      --archive owned-fstat-current102-r2-evidence.tar.xz \
      --expected-archive-sha256 SHA_FROM_REPORT \
      --expected-manifest-sha256 SHA_FROM_REPORT

The verifier checks the exact member set, regular file type, bytes, SHA256,
modes, complete tar identity, source-version mappings and external manifest
bindings. It executes no semantic acceptance oracle. Optionally supply
--fresh-archive to read every member of the pinned fresh archive, and both
--compilers13 and --qualified-tools to read the two complete tool archives.

Default packaging/readback verifies the retained payload and full external
manifest mappings, rereads the external compressed archive identities and
retains the earlier fresh archive's complete member readback. It does not
claim another external member replay.

archive-parts.json lists ordered binary slices no larger than 1 MiB. Their
concatenation reconstructs the full original compressed archive without
recompression. The full versioned-source and fresh manifests are inside the archive.

## Original corrected execution and saved replay

Both R2 commands ran in:

    /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-source-r2

Actual command:

    /usr/bin/python3 -I -S -B /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-source-r2/tests/test_disk_init_getcwd_owned_current_fstat_runtime.py \
      --image-report /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-r2/image/link-report.json \
      --transport-report /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-transport-r1/report.json \
      --qemu /home/qian-qi/heptakernel-279157f5dc56/qemu-migration-rog-r2/runtime/run-qemu \
      --qemu-binary /home/qian-qi/heptakernel-279157f5dc56/qemu-migration-rog-r2/runtime/usr/bin/qemu-system-x86_64 \
      --output /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-owned-fstat-r2

Independent saved command:

    /usr/bin/python3 -I -S -B tests/test_disk_init_getcwd_owned_current_fstat_runtime.py \
      --verify-only /home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-owned-fstat-r2/report.json

TMPDIR was /home/qian-qi/heptakernel-279157f5dc56/tmp. Full resource limits,
environment and argv remain in each original durable request.json.
