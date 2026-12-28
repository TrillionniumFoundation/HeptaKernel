# 327-page owner-v2 lease: actual PC/Q35 execution evidence

`receipt.json` selects the successful r5 production report and separate
compiled/capture control report. This capsule preserves every r1–r5 attempt,
including its original source snapshot and unsuccessful observations.

The selected production consists of **two actual guests**, one PC and one Q35.
Together they perform **100 public HIA calls, including 58 lease calls and 32
hardware page faults**. Each checks the entire 327-page payload and rounded
tail, both 3,072-word physical table images, the actual boot/pool/owner/claim/
retirement records and twelve real allocated task frames. Final token: 16.
The complete caller requires 64,336 of the original 65,536 stack bytes under
the original three-times-plus-reserve policy.

Two deliberately incorrect Kernel sources are each compiled twice and run on
both machines. All four guests detect the intended error. Ten independent
physical-capture mutations are also rejected. Control calls are recorded
separately from accepted production calls.

The joined XZ archive contains the original 13 ordinary + 3 Kernel object
build, the original native gate data, every guest executable, the complete
physical captures, all source inputs, four original compiler profiles, the
complete captured/locked QEMU runtime and direct host tool binaries. Members
retain original absolute paths beneath `fs/`; extraction does not by itself
change absolute paths in existing reports. For new execution, use the fresh
output commands in `docs/native-directory-workspace327-lease-guest-v1.md`.

The archive is split into chunks of at most 8,000,000 bytes. Verify the complete member
set, sizes, permissions and SHA-256 values without extracting or executing it:

```sh
python3 -I -S -B validation/native-directory-workspace327-lease-guest-v1-20261228/verify_capsule.py
```

The verification script itself, `manifest.json`, `receipt.json` and this README
are outside the archive to avoid self-referential hashes. Their normal Git
history binds their published versions. The compiler/guest source snapshots
inside the archive are complete copies, not path-only manifests.

This qualification uses an isolated, exclusive BSP fixture. The default
runtime has not selected it; production SMP/NMI synchronization, the default
four-stack/layout obligation, system-wide workspace lifetimes and full Linux
compatibility remain outside this accepted result. The receipt retains
`default_runtime_adopted=false` and `full_linux_acceptance=HOLD`.
