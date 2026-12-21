# Syscall-frame admission around owned TLS SET

## Implemented boundary

The HIA frame adapter accepts three disjoint roots: a 160-byte captured x86-64
register frame, a 64-byte entry binding, and a 1,280-byte exclusive work root.
It dispatches low-32-bit syscall number 158 with low-32-bit ARCH_SET_FS or
ARCH_SET_GS options. Other numbers and options return the explicit delegate
status without changing any root. ARCH_GET_FS and ARCH_GET_GS remain delegated;
the adapter does not implement their user-memory copyout.

The first 1,024 work bytes keep the existing owned TLS coordinator layout. The
remaining 256 bytes freeze the complete entry frame, entry binding, phase,
previous owner phase, and the actual full-u64 coordinator return. The ordinary
admission module checks exact shapes, the existing default-frame data contract,
single-BSP CPU 0, nonzero task/incarnation/ownership epoch, an exact current owner
identity, generation capacity, settled owner state, and a usable private tail.
It refuses pending or failed ownership without resetting it.

The extended coordinator retains every original coordinator function body
byte-for-byte. Its new wrapper calls ordinary prepare, then the original local
SET function, records the actual complete return word, and calls ordinary finish.
This preserves the released TLS-call compiler's privileged-import whitelist.
The six-object graph adds one ordinary admission object and replaces the
coordinator object with this extended module; the four owner, planner, snapshot,
and SET provider objects remain complete original objects. It does not claim
that the extended coordinator ELF is identical to the earlier coordinator ELF.

Completion rechecks every entry frame and binding byte, request arguments,
current owner identity, the actual return word, and the exact generation
transition. A completed SET publishes zero in frame RAX. The planner's explicit
out-of-range denial publishes -EPERM without advancing ownership. Other failure
states do not publish a Linux return value: the wrapper refuses and leaves the
captured frame intact. A failed completion leaves the tail prepared. There is
no automatic pending/failed recovery.

## What the fixtures establish

The host runner executes the actual extended coordinator and admission objects
with the original ordinary owner/planner plus separately compiled, data-only
snapshot/SET doubles. It binds every object byte, declared relocation and profile
metadata, decodes the entire loaded text to reject privileged instructions,
observes full backing allocations and guards, and rereads every saved call.
It tests stale identity, corrupted frame/binding words, shape refusal, full-u64
provider status, stale receipts, and repeated calls on an unchanged work
allocation. Fixture finish inputs remain independent control inputs, not real
hardware execution.

The normal guest runner loads the complete original privileged snapshot/SET
providers with the new adapter on PC and Q35. It observes FS base, inactive GS
base, active kernel GS base, both selectors, machine flags, CS, RSP, and preserved
registers before and after every entry. It compares the entire guarded three-root
allocation and original graph text, checks full ELF64-to-ELF32 load and metadata
identity, and analyzes every synchronous direct call with the existing fixed
64-KiB stack policy (three times measured depth plus 4,096 reserved bytes).

The guest's frame is synthetic input created in CPL0. Its RIP/RSP fields are
unaccessed data values; the fixture does not execute them or prove their
user-memory mappings. It does not observe an actual user SYSCALL capture,
scheduler-selected current task, interrupt nesting, NMI exclusion, task migration,
or hardware task authentication. The fixture's negative controls restore private
variants only after recording all bytes; that restoration is not runtime recovery.
Normal successful calls retain the same exclusive work allocation and advance
its original owner generation.

## Reproduction

Build the unchanged prerequisite owned TLS graph with its strict released
TLS-call source materialization and existing provider reports. Then run:

~~~sh
python3 -I -S -B tools/author_disk_init_tls_frame.py --check
python3 -I -S -B tests/disk_init_tls_frame_build_support.py \
  --original-native-report /absolute/original-native/report.json \
  --disjoint-compiler-dir /absolute/disjoint-compiler \
  --output /absolute/frame-native
python3 -I -S -B tests/test_disk_init_tls_frame_host.py \
  --native-report /absolute/frame-native/report.json \
  --output /absolute/frame-host
python3 -I -S -B tests/test_disk_init_tls_frame_host.py \
  --verify /absolute/frame-host/report.json
python3 -I -S -B tests/test_disk_init_tls_frame_normal.py \
  --native-report /absolute/frame-native/report.json \
  --qemu /absolute/qualified/run-qemu \
  --qemu-binary /absolute/qualified/usr/bin/qemu-system-x86_64 \
  --output /absolute/frame-normal
python3 -I -S -B tests/test_disk_init_tls_frame_normal.py \
  --verify /absolute/frame-normal/report.json
~~~

The QEMU wrapper and underlying binary have distinct identities. Saved
verification rereads the exact source closure, producers, complete images,
metadata, capture records, and stack analysis without another subject call or
guest boot. A report is PASS only after the runner has actually completed all
checks; compiler success alone supplies no runtime claim.

## Remaining integration

This component is not connected to the production default runtime. A subsequent
transport must derive its entry binding from protected current-task authority,
capture an actual syscall frame, preserve active-kernel-GS and task identity
across the complete transaction, and establish the required exclusion boundary.
The default scheduler's older zero-FS/GS assumptions also require explicit
review before changing production behavior. User copyout, migration, interrupts,
task lifetime, SMP, and recovery remain separate obligations.

The full Linux replacement target remains HOLD: its 17 acceptance gates, 422
syscalls, and 347 families are not closed by this component qualification.
