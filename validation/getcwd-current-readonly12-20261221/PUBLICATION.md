# Publication transport for readonly current102

Thirteen ordered slices, each no larger than 1 MiB, are published in parts-1m/.
archive-parts-1m.json records their order, sizes, SHA256 values and Git blob
identities. archive-parts.json preserves the producer's original thirteen
slice identities. The local delivery reproduces every original slice from
the single downloaded archive and verifies those identities. No payload was
downloaded twice or recompressed.

Reassemble the files in manifest order and verify each part. The full archive
is 13,080,924 bytes with SHA256:

    8705708f25b7da49ca90759e27ebc0bf4a049ab6758a33fe05a836b72f73c254

Then follow README.md and keep both Python verifier files together. The full
2,584,492-byte readonly manifest and complete fresh/native/tool manifests
remain inside the archive, without separate large-manifest copies in Git.

Independent local CLI readback verified all 3,178 members, their names, file
types, modes, byte counts and SHA256 values, and the complete tar identity.
It verified 599 exact source identities, 1,230 typed receipt bindings and the
readonly flag plus both actual QEMU blockdev definitions for every case.
The 200 chunk records bind a single fixed remote version. The exact local
command, complete stdout/stderr, exit status and transfer receipts are retained.

The original readonly cohort has twelve actual boots: four successful
programs and eight expected refusal cases, with 308 calls and completed
returns. Its independent saved command performed twelve unchanged full oracle
replays and no new guest/compiler work. Original actual/saved requests, all
complete output directories, logs, dumps, disks and reports remain unchanged.
The readonly output, schema and manifest are separate from the prior writable
ordinary cohort and the owned-fstat qualification.

This delivery executes zero guest, compiler or semantic-oracle commands.
Default byte readback verifies complete external manifest mappings; it binds
the existing local fresh compressed archive identity and retains earlier
external member verification, without claiming a new complete external member
replay. README.md lists the external native/tool archives and host requirements.

getcwd calls remain zero. Runtime integration and default-runtime integration
remain false, and whole-Linux acceptance remains HOLD.
