# Ordinary Linux time64 native qualification — 2026-12-23

The values campaign starts from main `cfe666dd78c11bb8017004c1b0b05b002a1672b5`.
It compiles the existing HIA source without changing its source or ABI.

| Stage | Observed result |
| --- | --- |
| Original tool restoration | PASS; all 455 original capsule members checked; 43 qualified files restored |
| Independent values models | 10 tests; 2,218 vectors |
| Actual-HIA source interpretation | 7 tests; 2,218 vectors; 9 semantic counterexamples |
| Observer controls | 17 tests; no native-call credit |
| Native object | 2 identical subject compilations; 1 Core gate compilation; 1 ordinary gate call |
| Standalone stack checks | 5 exports; maximum required 14,176 of 65,536 bytes |
| Actual values host calls | 4,436 returns; complete root/guard comparison of 788,978 bytes |
| Saved replay | 4,436 original observations; zero new compilation, decoder, library load or subject call |

`raw-evidence.tar.xz` retains the build inputs and original tool qualification,
all object/link/admission/decoder artifacts, complete host observations, call
journal and saved replay. Original source-interpreter evidence remains separate
from machine-code execution. Paths in the raw reports identify the original
workspace; reproducing at another path means running the documented fresh build,
not rewriting historical receipts.

The earlier compile probe and all stage logs are retained in the archive as
separate observations and are not added to the final paired-build counts.
The capsule has 159 regular members and 18,394,261 uncompressed bytes. Every
member was read back against the original bytes and mode. Its size and digest
are recorded in `manifest.json`. The separate source-only rerun's whole-checkout
snapshot is not duplicated in this native capsule.

No guest boots, actual clock syscalls, privileged instructions, scheduler events
or default-runtime installation are claimed. Full Linux acceptance remains HOLD.
See [the build and scope guide](../../docs/native-linux-time64-native.md).
