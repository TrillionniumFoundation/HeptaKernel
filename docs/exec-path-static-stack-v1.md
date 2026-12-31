# Complete static stack bound for owned pathname capture

The unchanged five-object graph has a **30,600-byte bound below entry RSP**.
The external CALL return address adds 8 bytes, giving **30,608 bytes per
invocation**. Applying the existing threefold-plus-4096 margin arithmetic
requires **95,920 bytes**.

| Candidate | Complete invocation fits | Required margin fits | Actual CLI outcome |
| --- | --- | --- | --- |
| 65,536 bytes | Yes | No; 30,384-byte deficit | MARGIN_INSUFFICIENT, exit 1 |
| 131,072 bytes | Yes | Yes; 35,152-byte surplus | STATIC_STACK_PASS, exit 0 |

These are arithmetic candidates. No configured kernel stack, default runtime or
syscall dispatch changes. The capture-to-prepare owner, its providers and the
complete callback graph require separate combined-object analysis.

## Actual readback and analysis

The checker rechecks the pinned complete original static report, all **265 frozen
source inputs**, and all **323 build artifacts**, then reads them again after
analysis. The input directory must contain exactly those artifacts plus its
original report, with no symbolic links. Absolute paths in the report are mapped
relative to the original output root, so the actual restored directory may move.

It independently repeats the original five-object binding: complete text bytes,
**four provider rel32 calls**, both ABI metadata sections, the caller's four
User-view records, and its two ordinary provider bindings. All five object
digests and the complete linked ELF remain unchanged.

The original instruction decoder and Analyzer definitions from
tools/check_disk_init_boot_stack.py are used unchanged. The original ELF and ABI
reader definitions are selected from complete pinned source files without
importing their mixed native transport modules. Every selected definition and
its source identity are recorded. The only launched executable is the recorded
objdump, with the original decoding arguments. The checker retains the actual
decoder text streams and returns the unchanged CompletedProcess to the original
decoder.

The linked text has **245,293 bytes** and **37,700 decoded instructions**. The entry
graph reaches **103 functions, 37,696 instructions, and 696 direct call sites**.
Every instruction belonging to the five objects is covered; the remaining four
instructions are linker padding NOPs. All internal CALL return addresses are
included. The external return address is counted separately so it cannot be
silently omitted.

There are **147 UD2 sites**, treated as terminating synchronous paths. Their
exception handling and fault recovery are separate obligations. The existing
analyzer rejects indirect calls, recursion, unsupported instructions, unknown
stack mutation, unbalanced returns and inconsistent stack states at control-flow
merges. Caller-owned raw, context and workspace extents remain external roots;
this graph does not allocate their entire storage on its execution stack.

Both retained runs have zero HIA compiler invocations, generated-library loads,
subject calls, physical-copy executions and guest executions. This is a stack
depth and local-reference analysis, not arbitrary memory safety or functional
qualification of native or guest execution.

## Longest chain and the actual optimization target

The machine proof uses addresses and actual call targets. A separate diagnostic
associates **98 HIA function bodies and five export wrappers** by source order and
checks every one of the **696 call-target multisets**. That structural attribution
matches all calls. It is not a compiler source map or a compiler correctness
proof, and the stack bound does not depend on these source labels.

| Object | Attributed body | Object offset | Contribution to longest chain |
| --- | --- | ---: | ---: |
| Capture | Export wrapper | 37,950 | 128 |
| Capture | native_disk_init_exec_path_capture_v1 | 0 | 1,536 |
| Capture | epc_vectors | 14,958 | 1,344 |
| Capture | epc_owned_capture | 19,520 | 1,840 |
| Capture | epc_owned_vector | 27,558 | 2,944 |
| Capture | epc_owned_copy | 22,872 | 2,480 |
| Plan | Export wrapper | 49,885 | 128 |
| Plan | native_disk_init_usercopy_plan | 0 | 2,944 |
| Plan | uc_owners | 5,409 | 2,368 |
| Ownership | Export wrapper | 87,836 | 128 |
| Ownership | native_disk_init_anon_ownership | 0 | 4,208 |
| Ownership | f4 | 22,337 | 9,488 |
| Ownership | f2 leaf | 13,897 | 1,064 |

These contributions total 30,600 bytes. Each nonleaf contribution includes its
local debt plus the next 8-byte return address. Ownership f4 has **9,480 bytes of
local caller debt**. Aggregate contributions are capture **10,272**, plan
**5,440**, and ownership **14,888**. Transfer and root-stat code are fully covered
but do not lie on the maximum path.

A 65,536-byte candidate permits at most **20,480 bytes of complete invocation
depth** under the margin rule. The current invocation therefore needs **10,128
bytes of actual depth reduction** to meet it. Reducing a single 2,928-byte
capture frame cannot close that gap. The large ownership frame and nested
plan/capture debts provide specific targets for a separate source/compiler
optimization, followed by fresh object binding and complete graph analysis.
The released ownership and plan providers remain unchanged in this result.

## Reproduce

Restore and verify all 609 members of the existing input archive:

    validation/exec-path-static-link-v1-20261230/original-evidence.tar.xz

Its 659,580-byte stream has SHA-256
50a4a475e550bfb7ecb507e384c7dcd3b88b9902a88f85158fa8191cc9175a04.
Pass the restored static-result directory directly. Original absolute paths
inside the report need not exist.

    python3 -I -S -B tools/check_disk_init_exec_path_stack_v1.py \
      --evidence-root /tmp/exec-path-inputs/static-result \
      --output /tmp/exec-stack-65536 --candidate-bytes 65536

This deliberately exits 1 with MARGIN_INSUFFICIENT, retaining a complete proved
bound and successful readback. An exception produces FAIL and must never be
accepted as the expected margin refusal.

    python3 -I -S -B tools/check_disk_init_exec_path_stack_v1.py \
      --evidence-root /tmp/exec-path-inputs/static-result \
      --output /tmp/exec-stack-131072 --candidate-bytes 131072

Both output directories must be fresh and outside the input tree and checkout.
Assertions must remain enabled. The analyzer and margin-policy sources are
pinned; each run records the actual interpreter and decoder identities.

## Durable evidence and executor recovery

The new evidence is under validation/exec-path-stack-v1-20261231. Its complete
original-evidence.tar.xz is **242,648 bytes**, SHA-256
d2c0ca09a1e72a26a09f13edd006da1211ee702d46a4c372648272e6d207c25b.
All **35 members**, totaling **7,881,136 uncompressed bytes**, were read back
against their size, mode and digest. The archive contains the complete fresh
candidate reports, exact commands and streams, full decoder text, reader and
analyzer snapshots, source-attribution diagnostic and output, and the complete
609-member original-input restoration receipt.

An earlier executor reset erased local reports and a separate 70-member archive
before upload. That lost archive is not retained evidence. The source was then
saved first in recovery commit 60f12df478aa21ce72a130f7acdaf6f1a8770bc5, the original
input archive was restored and verified again, and both candidate runs and the
source attribution were actually repeated. The retained 35-member archive
contains those new executions. The results reproduce the earlier observed
30,608-byte invocation and 95,920-byte requirement.

The missing complete stack measurement for this five-object input is closed.
The combined prepare graph, callback/kernel integration, asynchronous entry,
SMP, native/guest functional qualification and whole-Linux compatibility remain
separate work.
