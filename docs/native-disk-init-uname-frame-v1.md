# Native disk-init uname through owned usercopy

The versioned route exports `native_disk_init_uname_frame_v1` with the retained three roots: a 160-byte raw syscall frame, a 4,096-byte legacy user page, and a 122,880-byte disk-init context. It adds syscall 63 to the existing owned-usercopy dispatcher. The initial UTS owner introduced in `uname64_initial_uts_v1.hepta` supplies all six 65-byte fields.

## Implementation

The author derives the new program from the exact released `disk_init_usercopy_frame.hepta` source, whose SHA256 is `d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e`. An inverse transformation removes only the new import, selection edge, uname blocks, helper, and export rename, and reconstructs every original byte. The old VFS, ioctl, vector I/O, VM fallback, frame adapter, saved request, and process-stop code remain in that reconstruction.

The added branch masks the syscall number to its low 32 bits, checks the retained process state, validates the original raw frame, and snapshots its arguments. It borrows exactly 390 bytes at the existing stage offset 66,016 for the UTS owner. The output address retains its full 64-bit value.

For the legacy page, the whole 390-byte interval must fit before the helper writes any user byte. The last accepted start is 0x600e7a. Other addresses use the existing ownership planner and transfer terminal with copy-out direction 1 and a request length of 390. The caller checks the planned length before transfer, requires the transfer result to equal that length, and returns EFAULT for an admitted prefix shorter than 390. A terminal result inconsistent with the plan returns EIO. The stage suffix and VFS owner state are outside the added writes.

The route imports the existing planner and transfer terminal unchanged. It adds one initial-UTS import. Its object has 21 interface records and 38 relocations; the planner and transfer each have six call sites across the complete retained and new routes.

## Recorded qualification

The 2026-12-28 remote recovery build used all 13 compiler profiles restored from the repository's locked production-runtime capsules. The user-view compiler passed its original validator. Two compiler invocations with an empty PATH produced identical native ELF objects. The source/ABI author check, exact inverse reconstruction, imported signature and effect checks, all object records and relocations, and a separate saved-object replay passed.

The checked source and object identities are in `validation/native-disk-init-uname-frame-v1-20261228/summary.json`. The evidence archive contains the complete build directory, including source snapshots, native outputs, compiler streams, and report. It records a fresh remote run after the earlier cloud executor became unavailable; it does not reconstruct the unavailable run's raw evidence.

## Reproduce

From the repository root, restore the locked compiler capsule inputs and run:

~~~sh
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --output /absolute/output/toolchains
python3 tools/author_disk_init_uname_frame_v1.py --check
python3 tests/disk_init_uname_frame_v1_build.py \
  --user-views-compiler-dir /absolute/output/toolchains/profiles/user-views \
  --output /absolute/output/uname-build
python3 tests/disk_init_uname_frame_v1_build.py \
  --replay-report /absolute/output/uname-build/report.json
~~~

The replay rereads the recorded compiler, source inputs, snapshots, both native outputs, and the interface contract. It executes no compiler, kernel subject, or guest.

## Integration status

This batch qualifies deterministic native construction of the new caller. The default production object graph is unchanged. The wrapper's owned-memory behavior still requires the separate composed runtime and CPL3 campaign, especially split physical pages, read-only and unmapped suffixes, complete frame preservation, and retained syscall routing. The existing legacy-window uname guest campaign exercises a separate versioned caller. The full Linux rewrite remains in progress.
