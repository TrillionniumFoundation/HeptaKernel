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

## Added checked arithmetic component

The new source adds normalization, signed timespec addition and signed timespec
subtraction. Its explicit checked adapter returns EOVERFLOW for intermediate or
normalization overflow; it does not claim Linux unchecked-overflow equivalence.

`arithmetic-evidence.tar.xz` retains 128 regular members, 12,152,241 uncompressed
bytes, and the successful source/model/build/host/replay stages. Every member was
read back against its original bytes and mode. The archive is 327,076 bytes with
SHA256 `abf8b387db0bbd517ce08a5f624dce4bc7589dd560551543b3567266d3b2e980`.
Original qualified tool files are retained in the values capsule above.

| Arithmetic stage | Observed result |
| --- | --- |
| Independent models | 11 tests; 2,415 vectors |
| Actual-HIA source interpretation | 10 tests; 2,415 vectors; 13 semantic mutation witnesses |
| Division and signed-fit controls | 197 division inputs and 610 signed-fit inputs |
| Native object | Two identical 10,936-byte objects; ordinary gate admission |
| Standalone stack checks | Three exports; maximum required 15,232 of 65,536 bytes |
| Actual host calls | 4,830 returns; 1,001,665 complete root/guard bytes compared |
| Saved replay | 4,830 original observations; zero new compilation, decoder, library load or subject call |

The first shared-build command exited 120 while the shared workspace had zero
free space; both original streams were empty and no build report was produced.
The second attempt uses a new output directory and passes after moving this
task's separate whole-checkout source snapshot to temporary storage. Other tasks'
files were not deleted. That environmental failure is not relabeled as a HIA
compiler rejection or a passing run.

## Strict replay validation and fresh R3 campaigns

Review identified four acceptance gaps in the initial shared runner: an empty
or partial-export corpus could pass, replay did not bind the admission receipt,
the reported Disjoint compiler could identify a sibling file, and the replay
audit did not enumerate `ctypes.call_function`. The runner now validates complete
case coverage and argument shape, exact compiler identity and command records,
the full locked gate/link receipt, and the expanded audited execution boundary.

`strict-replay-evidence.tar.xz` preserves fresh builds, host calls and saved
replays for both components after those changes, plus the control logs and
the values source suite rerun through the existing pinned-input wrapper. It has
301 regular members and 20,173,516 uncompressed bytes. All original member bytes
and modes were read back. The archive is 452,532 bytes with SHA256
`dd59b1a9a396e5d9eb155237685b49ea88cca9775290ee363f53811621c5cba9`.

| Final validation | Observed result |
| --- | --- |
| Observer and replay controls | 17 + 25 tests pass; no subject execution |
| Existing stack analyzer controls | 5 accepted + 22 rejected fixtures; no fixture execution |
| Values R3 | 79 source inputs; 4,436 actual calls and 788,978 complete root/guard bytes |
| Arithmetic R3 | 79 source inputs; 4,830 actual calls and 1,001,665 complete root/guard bytes |
| Saved R3 replays | 9,266 original observations; zero new compilation, decoder, library load or subject call |

The initial stack-control invocation omitted its required output argument and
exited 2. The original error streams and corrected successful run are both
retained. The R3 totals replace earlier campaigns for current qualification;
they do not multiply coverage by adding repeated runs. `strict-replay-manifest.json`
records the final evidence identity. Full Linux acceptance remains HOLD.

## Loader metadata admission and R4 campaigns

The shared ordinary ELF reader now checks the metadata actually used by the
dynamic loader, including `PT_DYNAMIC`, `.dynsym`, symbol visibility and values,
the exact string/hash tables, executable segment bounds and the absence of
constructor/IFUNC/dependency hooks. Twelve offline controls retain a known
ordinary library and reject mutations without loading it.

`loader-evidence.tar.xz` contains fresh R4 values and arithmetic builds, native
observations, saved replays and original control logs. Each build binds 80 source
inputs. Values pass 4,436 calls and arithmetic passes 4,830 calls, with the same
complete root/guard totals and standalone stack requirements recorded above.
Each saved replay adds zero subject calls, library loads, compilers or decoders.

The archive has 219 regular members and 17,647,085 uncompressed bytes; every
member was compared with its original bytes and mode. Its size is 399,620 bytes
and SHA256 is `6aa91fb4cf1853689e3486713b2a9bae88e35e46b3cc098fb57cd835819cfb79`.
The manifest is `loader-manifest.json`. R4 is the current shared-runner result;
R1–R3 retain their historical source snapshots and are not double-counted.
