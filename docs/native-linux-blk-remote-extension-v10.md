# Exact clean remote replay of small copied-value extension v10

The ordinary post-v9 extension remains a distinct small linked subset,
not a union replay with v9. On the Dot, 24 exact remote text files
were fetched from the fixed #440 commit cdcab6eee9200690dd887851ab82712a789f4fcf
(18 files) and the six exact external provider commits specified by the
historical v10 lock (one source each from the pinned #434, #438, #439
and #442 commits). Git blob SHA-1, source SHA-256 and length of each
file were checked before placement into a fresh stage. No existing
local HeptaKernel or provider source file was used.

The wrapper verifies that exact stage roster, the immutable original
verifier, provider source blobs/commits and historical receipt before
compilation. Three changed-provider/verifier/model checks fail before
creating a build directory. Then the unchanged original v10 verifier
runs with the pinned compiler. Actual terminal exit 0, empty stderr,
and the raw output and replayed receipt are retained. Historical and
replayed receipt bytes are identical:
392cc1e51c590f10f542d80b2632002e9e5fe96677395ffcf28d8e15b7d17ae1.
The evidence reproduces 14 ordinary objects, 52 exports, 15 direct
relocations and 12,000 copied-model linked calls, including the
opposite-order cold links. The stage roster is verified again after.

Run using a stage populated only from exact remote refs and paths
in the manifest:

    python tools/verify_linux_blk_remote_extension_v10.py --stage /path/clean-stage --compiler /path/compiler --build /path/fresh-build --output /path/fresh-evidence

No whole-kernel, v9 union, actual device, real settings, or production
integration claim.
