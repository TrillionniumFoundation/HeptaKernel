# Native HIA full-u64 syscall dispatch

The strict unfiltered campaign passes eight mapped cases on PC/Q35: **16 guests,
48 actual native captures, 48 dispatcher call/return pairs and 48 CPL3 returns**.
It observes 32 classified read/write requests, 16 unsupported results, 16
completion-only INT80 events and zero data-copy page faults. Every call compares
all 21,448 root bytes and its complete captured/returned frames. The final
receipt rereads 186 source inputs, 17 tools and 1,421 artifacts.

Assembly now calls the HIA dispatcher unconditionally. The original compiler,
coordinator source, ordinary providers, copier and positive fixtures remain
unchanged. A separate combined translation unit adds the full-u64 dispatcher.
Its 6,221-byte original internal-function prefix is exact; the moved public
wrappers preserve their instructions and original targets, with only precisely
decoded relative-call displacements changing.

The two additional mapped cases preserve raw numbers `0x100000000` and
`0x100000001` and return full-width `-ENOSYS` without modifying any root. Linux
signed-low32 normalization remains a separate entry adapter. Internal leaf-entry
counts are not independently measured; the 32 read/write inputs are classifications.

The stored source is now the exact complete 11,187-byte HIA translation unit.
The earlier headerless source and its successful final1 runtime remain historical;
the unchanged whole-target checker required this complete-source correction.
The current final2 receipt binds the corrected source/contract/builder/lock,
with unchanged native objects, machine images and observed frames. Its counts
exclude the historical runtime. Original final1 and the exact five-file old
capsule are retained under `historical/runtime-final1/` and
`historical/fragment-capsule/`; the reviewed complete-source candidate is
under `historical/complete-source-candidate/`.

| Retained artifact | SHA-256 |
| --- | --- |
| Final campaign report | `2e6b9584a17b1ff3f41a8875cdcf3c951199479f21506bc98f476591dd1bde30` |
| Strict graph report | `e6ca2eedd3a54404179c3a19ccfdd4d3815027640964dc9931b6f05c82198ae3` |
| Graph lock | `7334eb60510d009ffcb4cf43456932c2127825eb8cca0250434577417f6a24ff` |
| Native object | `bf200e1ab1a4fa41cf147f0354a7e3328204138a1fac06927679149d01cea8b2` |
| Evidence archive | `a9ee3c533c4f48c5e89968890e0794685cfc155cf75111f87abdc4ac747ac416` |

`originals.tar.xz` is 2,956,748 bytes and contains 5,185 regular members
(128,175,077 uncompressed bytes). The manifest binds every original path,
member name, byte count and SHA. Prefixes preserve the final `campaign/`,
`historical/build-dev1/`, `historical/build-dev2/`, `historical/assembly-dev1/`,
`remote-ci/` and `integration/` originals. Embedded report paths remain intact.

The first compile-only observer incorrectly required the complete old text
to remain a prefix; its original assertion result remains **FAIL**. The
corrected observer binds the compiler's actual export-wrapper layout. Neither
compile-only history nor assembly-only preparation is counted as guest execution.
The final campaign supplies both the strict public-lock rebuild and runtime result.

The retained preceding [Linux reference CI](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48707788004)
passed at `59a71657e7ddafd0b32c918d15939c234f957325`; its original artifact ZIP,
remote metadata and verification of 52 artifacts/six source inputs are included.
That result is reference-only and adds no HIA target coverage.

See [the exact dispatcher contract](../../docs/native-vfs-usercopy-dispatch-syscall.md).
Assembly frame/view marshaling, default-boot adoption, generic process/SMP
ownership, syscall-time fault recovery and general privileged linking remain
open. Full Linux acceptance is **HOLD**: all 17 whole-system gates, 347
source-family obligations and 422 complete syscall obligations remain pending.
