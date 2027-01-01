# Prepared shared-VM caller: independent static build

This tool prepares one compiler-produced VM-view object from the exact
published prepared coordinator. It does not link the caller, construct a
privileged terminal substitute, call any subject export, or activate a
runtime route. A successful build has status COMPILED_STATIC. It is not a
transaction, syscall, guest, physical-ownership or whole-caller stack receipt.

The builder, reader and source controls are new qualification tooling.
Their publication alone does not claim that the prepared HIA source has
compiled. An actual compiler run must produce the report and original object
before the static native stage can be credited.

## Recorded source checks

Python 3.12.16 parsed both new Python files, the source binding check passed,
and all 14 source/ABI and frozen-tree controls passed. These controls checked
full-width results, mutable capture arguments, privileged effects, record and
call counts, export/root contracts, and byte/mode/symlink/input-inventory
preservation. They invoked no subject compiler, subject export or guest.
The actual two-compile object gate and its saved-object replay remain pending.

## Inputs and compiler

The immutable subject is:

- src/disk_init_prepared_shared_vm_coordinator_v1.hepta
- compatibility/disk-init-prepared-shared-vm-coordinator-v1-abi.json
- compatibility/disk-init-prepared-shared-vm-coordinator-v1-contract.json

The existing author must reproduce all three complete byte streams and the
194,048-byte original shared coordinator inverse. Its eight predecessor and
ordinary-provider inputs remain pinned. This builder adds independent,
literal signatures for the three exports and eleven imports; record counts
are not accepted from the object or from its ABI JSON alone.

The locked compiler is hepta.hia.vmview-compiler.v1, producing
hepta.hia.program.vmviews.v1 payloads. Its compiler-rebuilt-2 is 885,855 bytes
with SHA256:

    e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b

The original bootstrap_hia_vm_views.validate_compiler function verifies the
complete released profile, including its preserved locks, source inventory,
bridge, successor rebuilds and recorded qualification artifacts. The builder
copies the entire validated profile byte for byte into its own output,
preserves file modes, revalidates that copy and executes only the copied
compiler. Original profile reports retain their original contents and paths;
copying them does not create new compiler-bootstrap observations.

The source inventory includes the builder, its controls, the existing
source-model test, the author, all pinned inputs and the complete static
local Python import closure. All source files and compiler-profile artifacts
are rechecked after compilation. Extra files, changed bytes or changed modes
in a frozen tree prevent verification. Symlink artifacts are refused.

## Commands

Source and custody controls execute no compiler and load no subject object:

~~~sh
python3 -I -S -B tests/disk_init_prepared_shared_vm_coordinator_v1_build_support.py \
  --check-source
python3 -I -S -B tests/test_disk_init_prepared_shared_vm_coordinator_v1_static.py
~~~

The actual static native build is a separate action:

~~~sh
python3 -I -S -B tests/disk_init_prepared_shared_vm_coordinator_v1_build_support.py \
  --vm-views-compiler-dir /absolute/qualified/profiles/vm-views \
  --output /fresh/prepared-shared-vm-static-v1
~~~

The output directory must be fresh and separate from the compiler profile.
Each of two compiler subprocesses receives the identical HIA bytes over
stdin, an empty PATH and a 60-second timeout. The subprocesses inherit the
outer process group; they do not create a session that escapes outer
cancellation. Their stdout and stderr are retained separately. Successful
outputs must be byte-identical ELF64 x86-64 relocatable objects, with empty
stderr. Python never emits subject machine code.

A report records each compiler launch attempt before the subprocess call.
A launch or wait exception is not relabeled as a completed invocation.
Timeout output is retained when available. FAIL does not assert a completed
compiler total; the attempt records and saved streams retain the observed
boundary. COMPILED_STATIC requires both subprocess returns with exit zero
and complete object verification.

The saved static reader performs no compiler or subject calls:

~~~sh
python3 -I -S -B tests/disk_init_prepared_shared_vm_coordinator_v1_build_support.py \
  --verify-report /fresh/prepared-shared-vm-static-v1/report.json
~~~

It requires the original source root and original qualified profile to remain
available with the recorded identities, as well as the saved profile copy
and artifacts. It does not rewrite old absolute paths or loosen a frozen
reader to accept a relocated cohort.

## What the object gate proves

The frozen vm_views_contract.inspect_object observer checks every section,
metadata record, symbol and relocation against the independent signatures:

| Observation | Required value |
| --- | --- |
| VM objects | 1 |
| Metadata section | .hia.vabi |
| Metadata magic | HIAVMW01 |
| Metadata contract | 3 |
| Metadata records | 14: three exports and eleven imports |
| External call relocations | 19 |
| Export argument shape | readbuf[12288], readbuf[12288], mutbuf[40960] |
| Export machine words | 6 |
| Export result/effects | u64; privilege, read, write, trap |

The two exact privileged imports remain native_disk_init_anon_publish and
native_disk_init_anon_zero, with four and one call sites respectively.
Their implementation objects are neither built nor loaded. All eleven
imports remain unresolved in the relocatable caller object.

The new capture import has one mutbuf root, two machine words and a u64
result. The new preparation import has readbuf, readbuf, mutbuf roots,
six machine words and a u64 result. Their signatures are checked here;
their provider objects and execution receipts are separate evidence.

## Deferred gates

This build makes no ordinary-provider admission or import-binding claim.
The expanded ordinary dependency graph must separately bind real original
providers plus preparation, admission, scalar limit checking and capture.
A source-derived graph inventory is not an observed native gate result.

There is no caller link, loaded-caller text proof, real terminal binding,
complete transitive caller stack proof, boot/callback adjacency proof,
shared-owner transaction campaign, or guest execution in this output.
The original budgets remain boot 65,536 bytes, fault 16,384 bytes and
syscall/IRQ 262,144 bytes each. Earlier standalone component stack reports
do not qualify the changed whole-caller graph. Full Linux acceptance
remains HOLD.
