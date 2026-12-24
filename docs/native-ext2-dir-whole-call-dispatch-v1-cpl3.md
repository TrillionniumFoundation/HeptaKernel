# Single-dispatch whole-call CPL3 transport

The successor has its own deterministic assembly/linker fixture and trace
version 2. The original whole-call CPL3 fixture, source and original
qualification are unchanged and remain independently executable.

The transport uses the new six-register-word User-view interface:
image pointer/length, 123,040-byte context pointer/length, and owner
pointer/length. The raw 160-byte capture frame is the contiguous trailing
sibling of the original 122,880-byte system root; both have one shared outer
guard pair. It copies the actual Capture frame into that sibling, makes one
direct dispatcher call, and copies the final raw frame back only on COMPLETE.
FATAL stops and all other dispatch refusals fail closed; the transport never
supplies a synthetic raw result or selects a private stage. The 1,024-probe
limit belongs to the existing HIA dispatcher.

The new source-exact transport suite assembles real objects for all ten
retained original CPL3 cases. It checks the seven direct external relocation
sites, binds all six argument register-load bytes to their expected values,
asserts no predecessor begin/copy/probe/replay import in the assembly, checks
the exact contiguous context section, and rejects two actually assembled
wrong-ABI/extra-native-call controls. The original 15 dispatcher source
controls also pass.

```sh
python3 -I -S -B tools/author_ext2_dir_whole_call_dispatch_v1_cpl3_fixture.py --check
python3 -I -S -B tests/test_ext2_dir_whole_call_dispatch_v1_cpl3_transport.py -v
python3 -I -S -B tests/test_ext2_dir_whole_call_dispatch_v1_source.py -v
```

The transport-only increment does not itself
claim an executed HIA graph, a linked mixed-profile image, a guest boot,
a native call, observed internal stages, default-runtime integration or full
Linux acceptance. Those require separate linked graph and real guest receipts.


## Linked and real guest qualification

The successor runner independently recovers the exact committed R2 archive
(519 selected immutable provider/compiler/input files) and the original locked
QEMU runtime (171 selected files). Only selected member bytes and modes are
credited to the recovery. The complete compressed archives are SHA-256 bound;
no prior native or guest result is counted for the successor. All 329 original
source-closure files match current bytes.

The new dispatcher is compiled twice by the pinned User-view compiler; both
actual objects are identical and agree with the published dispatcher preflight
object. The other fourteen exact original objects are retained and their
original two-output receipts, metadata and complete native byte bindings are
rechecked. The ordinary nine-object gate is independently compiled and called
on the new host; it does not claim mixed-profile gate admission.

Each of the ten original stimuli links a fresh 15-object ELF64/ELF32 pair,
with complete allocated-section equality, 12 exact external relocation
bindings and unchanged Capture/IRET terminal identities. The original native
analyzer proves a 38,040-byte native chain and 38,288-byte actual peak;
the unchanged threefold margin, 64-byte guard and 4,096-byte reserve require
119,024 of the original 262,144 bytes. The callback has one dispatcher invoke
and no transport stage loop.

The actual new matrix completed **20/20 isolated PC/Q35 guest executions**
using the original QEMU 10.0.13 binary, wrapper and complete runtime inventory;
no networking, injected provider, writable disk or timeout relaxation is
used. The ten cases retain their independent original public result, cursor
and record expectations, including the real ordered refusal sequence
`[-9,-14,-22,-22,80,0]` on both boards.

| Observed successor qualification | Count |
| --- | ---: |
| New linked cases / real guests | 10 / 20 |
| Direct native returns, including the dispatcher | 144 |
| Direct dispatcher returns / actual public user returns | 62 / 62 |
| Actual Capture entries / initial IRET entries | 82 / 20 |
| Returned records / native sector reads | 882 / 106,532 |
| Complete observed root bytes / disk image payload bytes | 435,760,128 / 54,544,384 |

Nested provider steps are independently modeled for the public observations,
not instrumented as native returns. The smaller direct-return count is a
changed observation boundary, not a speedup claim. Each input disk is
unchanged, and complete actual user-return bytes are checked. The preserved
1,024 maximum is separately source-tested; the selected real guests do
not establish arbitrary 1,024-probe workloads.

Local exact runtime report SHA-256:
`5128f4edbc24b4c9fb8aa9ba201287983bd8f32229727fb8cb0d63e23f044747`.
A separate saved run revalidated all 20 original successor guest traces and
all ten complete linked stack proofs. A process/load audit recorded zero
attempted subprocess launches or native library loads. Saved report
SHA-256: `c31d87d4af900234bd5e1362f63eda56a10244740448d6108c79c975056e2ab1`.
All 28 corruptions of the new actual trace are rejected by the independent
reader without new native execution or guests; the original intermediate
stage observation locations are not claimed for the successor. Controls
report SHA-256:
`1815f5ea5be76991c86dd11be66abeebaa8a885071bf2f3a567f29ab6e6a31cb`.

Reproduction entry points:

```sh
python3 -I -S -B tools/recover_ext2_dir_whole_call_dispatch_v1_cpl3.py \
  --output build/dispatch-v1-recovered
python3 -I -S -B tests/test_ext2_dir_whole_call_dispatch_v1_cpl3.py \
  --capsule build/dispatch-v1-recovered/graph/raw-evidence.tar.xz \
  --manifest build/dispatch-v1-recovered/graph/manifest.json.gz \
  --extract build/dispatch-v1-recovered/graph/extract \
  --qemu build/dispatch-v1-recovered/qemu/runtime/run-qemu \
  --qemu-binary build/dispatch-v1-recovered/qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output build/dispatch-v1-native
python3 -I -S -B tests/test_ext2_dir_whole_call_dispatch_v1_cpl3.py \
  --verify-saved build/dispatch-v1-native/report.json --output build/dispatch-v1-saved
python3 -I -S -B tests/test_ext2_dir_whole_call_dispatch_v1_cpl3_controls.py \
  --report build/dispatch-v1-native/report.json --output build/dispatch-v1-controls
```

The scoped PR/manual workflow uses these same entry points and original
timeouts; a hosted result is distinct from the local actual qualification.
Default runtime integration, general process residency, arbitrary fault
recovery, full Linux acceptance and full kernel rewrite remain HOLD.
