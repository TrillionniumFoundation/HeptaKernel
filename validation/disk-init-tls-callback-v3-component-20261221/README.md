# TLS default callback v3: completed ordinary component

This publication contains nine new source/doc paths and the exact qualified
native and ordinary-host artifacts. It does not select the candidate in the
default graph. Actual CPL3 capture/default integration is pending. Whole-Linux
acceptance is HOLD.

The native gate accepted 9 objects / 42 ABI records / 18 external calls.
Object capacity is 24; ABI record capacity is 1024. The unchanged 3x demand
plus 4096 reserve rule requires 52624 of the fixed 65536 bytes.

The ordinary host executed 1155 calls (337 accepted, 818 refused), including
259 same-allocation calls. All 5784240 backing bytes and 591360 guard bytes
were compared. There are zero real privileged-provider calls and zero guests.
The strict saved-types v2 revision replayed those same records and refused
12 bool/float controls without changing the original host source or trace.

The XZ capsule contains every complete native object, host doubles, linked
and shared ELF, full trace, source snapshot, compile/link command, original
dependency artifacts and referenced producer bytes. Its gzip manifest lists
all 3858 members / 80567728 original bytes, exact SHA256 and mode. Creation
reread every member and every corresponding original file.

The source root for independent original verification is:
 /home/qq/heptakernel-2a79-20261221/tls-default-callback-v3/source

Use the original private Binutils 2.44 PATH and LD_LIBRARY_PATH, and a private
TMPDIR. This decoder identity is required by the frozen stack report:
 /home/qq/heptakernel-2a79-20261221/tls-legacy/binutils244/root/usr/bin
 /home/qq/heptakernel-2a79-20261221/tls-legacy/binutils244/root/usr/lib/x86_64-linux-gnu

Original verifiers (all Python -I -S -B):
 tests/disk_init_tls_callback_v3_build_support.py --verify ../native-r1/report.json
 tests/test_disk_init_tls_callback_v3_host.py --verify ../host-r1/report.json
 tests/test_disk_init_tls_callback_v3_saved_types.py --verify ../saved-types-r2/report.json

See qualification.json for the exact reports and archive identity, and
../../docs/native-disk-init-tls-callback-v3.md for lifecycle and remaining
authority/interrupt/migration/recovery boundaries. The generic default bridge,
hardware protection and current-task source are not inferred from fixtures.
