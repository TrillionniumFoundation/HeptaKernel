# TLS callback v3: CPL3 qualification R3

The formal R3 campaign completed one PC and one Q35 boot: 30 actual SYSCALLs,
28 actual user returns, 16 applied TLS SETs, 20 legal FS reads, 24 legal GS
reads and two separate CPL0 terminal-reentry refusals. All 6144 paging entries,
630784 sidecar bytes, 62464 runtime bytes, 24320 frame bytes and 124 hardware
snapshots were checked. The 44 saved-byte/image negative controls add no
subject executions. Three separate-process original saved verifiers passed.

The admitted graph has 11 objects / 44 ABI records / 18 external calls.
Gate capacities remain 24 objects and 1024 ABI records. Four raw HIA terminals
are qualified separately; all 15 complete object texts and metadata are bound.
Native stack is 52624/65536 bytes; complete guest callback stack is 53296/65536,
under the unchanged 3x demand plus4096 reserve policy.

Each boot ends with owner generation8, entry serial15, sidecar TERMINAL5 and
runtime phase12. These state labels are retained per boot, never summed.
The non-TLS HIA delegate is explicitly a test stimulus. Its terminal16 is not
a complete default process exit; exit_publish and descriptor cleanup are not
claimed. The current default graph is not selected. Whole-Linux remains HOLD.

The first capture attempt stopped before any guest at the original stack
rule: capture_witness used LEA RAX,[RBP+0x10] with debt8/bp8. The R2 fix passes
the actual caller RSP as an explicit RSI scalar from both fixed callback
sites, and binds those exact MOV/CALL bytes. The checker, capacity and reserve
rule are unchanged. R2 executed two successful historical boots; its summary
also summed per-boot phase labels. R3 fixes only that summary classification.
The R1 failures and R2 originals are preserved; only R3's two boots are the
formal qualification counts above. R2/R3 complete ELF bytes are compared in
qualification.json.

The complete XZ capsule preserves sources, ordinary models, complete HIA
objects, raw terminals, observer and guest ELFs, full PC/Q35 captures, native
gate workspaces, tool/producer bytes, commands, strict reports and historical
failure evidence. The gzip manifest lists every member's original path,
SHA256, size and mode. Every archive member was reread against its original.

Authoritative root:
 /home/qq/heptakernel-2a79-20261221/tls-default-callback-v3

Original verifiers, Python -I -S -B, from source:
 tests/disk_init_tls_callback_v3_capture_build_support.py --verify ../capture-native-r2/report.json
 tests/disk_init_tls_capture_transport_build_support.py --verify ../capture-transport-r1/report.json
 tests/test_disk_init_tls_callback_v3_capture.py --verify ../capture-guest-r3/report.json

Use the original private Binutils2.44 PATH/LD_LIBRARY_PATH and a private TMPDIR.
The decoder identity is part of the fixed stack proof. See
../../docs/native-disk-init-tls-callback-v3-capture.md for the fixed
configuration-page, complete alias, actual frame, single-BSP and interrupt
boundaries. Saving a complete capsule is not a default runtime promotion.

## Archive delivery

The archive is published as two ordered parts to fit the tool transport limit.
Each part is 6807142 bytes. capsule-parts.json records each exact SHA256 and
Git blob identity, its offset, and the original full archive identity.
Concatenation was reread byte-for-byte against the unchanged original:

    cat tls-default-callback-v3-cpl3-r3.tar.xz.part00 tls-default-callback-v3-cpl3-r3.tar.xz.part01 > tls-default-callback-v3-cpl3-r3.tar.xz

The assembled file is 13614284 bytes and its SHA256 is
c1ef577ad7038710699612d99c5d84e0429ef10e8885b49fbc5675505ad75406.
The complete-capsule-manifest still describes this identical assembled archive.
The full archive's Git blob value is a local identity; only the two parts
are uploaded. No source, object, capture or original member manifest changed.
