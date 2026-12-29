# Compact ordinary ext2 readonly qualification

The independently named ordinary candidate passes the original full host corpus.
There are 469 exact original/candidate pairs and seven protected-buffer cases per
implementation: 952 actual native calls. The four original image shapes and all
six LARGE_FILE boundary cases are retained. All image, request and output roots,
actual canaries and both actual return values are preserved and compared, including
cases whose original oracle accepts any negative errno.

The original 18 helper functions and complete suffix remain byte-identical.
The public entry phase split has a checked full inverse, including one-to-one
SSA result renaming. The final source is separately bound to the unchanged
qualified link-views compiler and identical public ABI metadata.

The ordinary complete helper graph peak falls from 16,080 to 13,392 bytes.
Under the unchanged 3 x peak + 4,096 policy its requirement falls from 52,336
to 44,272 bytes within the same 65,536 reservation. These are standalone values.
This package does not recompute or claim the complete current103 boot stack.

The public saved replay verifies all 718 successful-run artifacts, runs the
unchanged original corpus oracle against all recorded full roots, compares the
seven observed protected cases, and reexecutes both static stack analyses.
It performs zero compiler, native-owner or guest calls.

## Preserved refusals

The three unsuccessful acquisition runs and the three isolated phase diagnostic
compiles are retained in full. Each candidate refusal has exit 2 and empty native
object/stderr. The final r3-to-r4 source change removes exactly three extra LF
separators between functions; every nonempty line is unchanged. The locked
compiler then accepts the same nonempty source twice. Earlier inputs, source
author snapshots, command streams, reports and complete compiler outputs remain
inside the archive. Those diagnostic attempts are not counted as qualification.

## Archive and reproduction

archive.json lists ordered parts and their full identities. Concatenate the parts
in that order and require the reconstructed size and SHA-256 to match archive.json.
archive-manifest.json lists every regular member, its original path, exact size and
SHA-256. Extract into a new directory with a data-only tar filter after verifying
the complete regular-member inventory. The producer compared each archived member
with its original full bytes and checked part reassembly.

The six qualified implementation/test/interface files plus the archive producer
are separately published. All source snapshots, original/candidate objects and
shared libraries, exact guarded-root bytes, fixture images and authored payloads,
compiler/link command streams, stack proofs, failures and replay evidence are
also retained. Identical guarded roots share one content-addressed file; each
record independently identifies its before/original-after/candidate-after roots.

From the repository, use new replay output:

~~~sh
TMPDIR=/home/qq/heptakernel-b6dee9659703/tmp make -f tools/ext2_readonly_compact_v1.mk verify-ext2-readonly-compact-v1 EXT2_COMPACT_SAVED_REPORT=/home/qq/heptakernel-b6dee9659703/ext2-readonly-compact-native-r4/report.json EXT2_COMPACT_REPLAY_OUTPUT=/home/qq/heptakernel-b6dee9659703/ext2-readonly-compact-independent-replay
~~~

The reader can remap archived run paths under the selected saved report's parent.
It requires the recorded qualified views profile and original source/tool
identities; the external qualified compiler installation is not duplicated in
this capsule. The runtime 101/102/103 sources and images remain untouched.
No QEMU, guest, device I/O, physical publication or default adoption is claimed.
Full Linux acceptance remains HOLD.
