# Legacy vector guests with the composed v2 router

These are the complete original preadv/pwritev and readv/writev guest regressions
after adding preadv2/pwritev2 to the common HIA entry. Both six-run campaigns
passed on actual QEMU PC and Q35 guests. Each includes production execution and
two actually compiled incorrect adapters per board. The controls replace the
original adapter under the same exported symbol; they do not add an object or
relax the existing 24-object prelink profile. The shared adapter is selected for
the whole guest; the pre-exec prefix contains no vector calls.

| Campaign | Runs | Positive raw captures | Positive common routes | Positive vector calls | Original report SHA-256 |
| --- | ---: | ---: | ---: | ---: | --- |
| preadv-r2 | 6 | 146 | 132 | 50 | `7acdf54d2bd95ed4a4b0790ce615382e26a7e46c372fc697492bb7e955e9d815` |
| iovec-r2 | 6 | 146 | 132 | 40 | `9b27de77b68037baa76d8d19c2dd618a2cf21a63d8867364947539b8f3813850` |

Each final report records `all_inputs_reread`, `live_inputs_reread`, and a zero
worker exit. The archives retain every original frozen source, compiler input,
object, linked native image, Linux reference, guest trace, packet/stage snapshot,
receipt, and report present in each source campaign. This is historical evidence
for those exact source hashes, not a claim that later edited harnesses are
byte-identical to the retained inputs.

The earlier `preadv-missing-bios-r1` and `iovec-missing-bios-r1` failures are also
retained in full. Those wrappers could not locate `bios-256k.bin`; no guest
success is credited to those runs. The successful rootless QEMU firmware probe
and the independently compiled replacement-control experiment are separate
archives. The original failed wrapper and its outputs were not overwritten.

## Verification and recovery

Run `python3 -I -S -B verify-archive.py` from any directory. It verifies each part
and concatenated archive hash, then every archived path, size, permission mode,
and SHA-256 against `artifact-index.json`, without extracting executable files.
The verification covers **9,681 original files / 424,389,165 bytes** across six
archives. `archive-verification.json` records the actual independent verifier
run. `pack-evidence.py` also reopened every member and rehashed every source file
before the immutable archive index was written.

To recover one campaign, concatenate its parts in `archives.json` order and
extract the resulting `.tar.xz`. Every archive uses a distinct top-level label.
No part exceeds 4 MiB. The serialised index binds the complete originals; the
summary is only a navigation aid.

This closes the bounded legacy-vector regression for the new common entry.
General faultable user copy, concurrent VFS behavior, unbounded resources, and
full Linux compatibility remain **HOLD**.
