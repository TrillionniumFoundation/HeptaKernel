# Clean remote two-head ordinary closure replay v9

This independently replays the exact existing v9 verifier from #440
commit `675af1efb936b09742476d5f88e436c5bf6adcbe` (verifier Git blob
`078ba0b2c0538a624811b25808b68fb5f2a7f8c6`) using the three external
provider source blobs actually fetched from #442 fixed commit
`710bb87c011f04a1c191ff86436854a29d489a4f`:

* div_u64: b7726b81864d67696159e8697beb1f95e26a1c63
* math64 div: cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61
* wide mul/div: 581035503b3454b8cbb5fce7a286adecbe9e0261

All 45 files were fetched with the GitHub plugin, holding exact commit
and repository path, and independently materialized as exact Git blob
bytes in an initially empty small directory. There are 42 #440 files
(22 internal source objects' inputs, 17 imported test modules, the
unchanged verifier, closure lock and retained receipt) and three
external #442 sources. No pre-existing local candidate source was used
for this replay. The materialization manifest records full source
commits, exact remote/stage paths, Git blob SHA-1, SHA-256 and length.
The external files are not copied into the #440 source tree.

To recreate, fetch the manifest's exact commit/path files into an empty
stage at their assigned relative paths and run:

    python tools/verify_linux_blk_remote_joint_v9.py --stage /path/to/clean-stage --compiler /path/to/pinned-compiler --build /path/to/new-build --output /path/to/new-evidence

The small wrapper checks every input identity, exact roster and compiler,
then executes the original v9 verifier unchanged, with no inherited
PYTHONPATH. The original verifier checks all 25 source/object identities
and import/export relocations. All 160,000 linked copied-value calls,
30 prelink controls and six actual missing-provider link refusals pass.
Both actual link hashes and transcript match the original retained
receipt byte-for-byte. The retained raw terminal stdout and stderr,
replayed receipt and wrapper receipt are actual execution evidence;
the wrapper verifies exit zero, empty stderr and unchanged inputs before
and after. In-memory drift controls on a provider source and verifier
refuse before creating any build directory.

This is reproducible ordinary scalar closure evidence only. The two
source commits were not merged; the external inputs remain separately
pinned. It establishes neither whole-kernel composition nor production
integration. No live device, queue, timer, rate or privileged operation
was performed.
