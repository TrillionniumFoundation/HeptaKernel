# Runtime107: owned uname with production initialization

The opt-in composer retains the complete runtime105 cold-memory and initial
user-entry paths. One assembly callback changes to
native_disk_init_uname_frame_v1. Two existing HIA objects are appended:
disk_init_uname_frame_v1.hepta and uname64_initial_uts_v1.hepta.

It requires a verified runtime105 report, a double-compiled uname caller
report, and the original native UTS campaign. The latter covers 3,746 frame
cases and seven direct owner calls. Readback checks both compiler outputs,
complete object text and resolved calls in the tested shared library, all
saved admission inputs, and exhaustive byte/canary observations.

~~~sh
python3 -I -S -B tools/author_disk_init_uname_runtime107_v1.py --check
python3 -I -S -B tests/test_disk_init_uname_runtime107_v1.py \
  --owner-report /absolute/uts-native/report.json -v
python3 -I -S -B tools/build_disk_init_uname_runtime107_v1.py \
  --baseline-report /absolute/runtime105/report.json \
  --candidate-report /absolute/uname-caller/report.json \
  --owner-report /absolute/uts-native/report.json \
  --output /absolute/new-runtime107
python3 -I -S -B tools/build_disk_init_uname_runtime107_v1.py \
  --verify-only /absolute/new-runtime107/report.json
~~~

Use the original runtime105 interpreter and GNU tools. Output must be a new
directory outside all source and input evidence.

All 105 original object receipts remain an exact inventory prefix. The two
appended owners occupy positions 105 and 106. Both ELF64 and ELF32 images must
pass complete native text/relocation binding, metadata ownership, original
transport and initial-entry proofs, four stack proofs over all 107 regions,
and complete observer-byte binding. A positive image_frozen_monotonic_ns is
captured only after full link and byte binding, for subsequent guest runners to
require that their workloads are generated after the executable is frozen.

The bootcall helper is an inverse-checked derivation of the runtime105 helper,
changing only the explicit inventory pair to 105→107 and its schema. The
original object order in the inventory and offsets within objects remain
fixed. Physical placement is independently rebound; unchanged absolute
addresses and cross-object physical order are not claimed. Six singleton
descriptor selectors isolate metadata without implicitly preloading objects.

Host tests assemble both complete boot observers and require identical
allocated contents with exactly one changed call relocation. Real ld fixtures
check metadata ownership and input order. Additional refusal cases cover
scope promotion, descriptor errors, output overlap, and mutated native
objects or tested-library bytes.

BUILT is static composition evidence with zero new compiler/native/guest
executions. It grants no guest qualification, default adoption, unified
mixed-profile admission, or complete Linux acceptance. The acceptance field
remains HOLD. Default runtime configuration and Makefile are unchanged.
