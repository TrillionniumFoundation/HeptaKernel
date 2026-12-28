# Native cold memory-success publication in the production runtime

This candidate composes the qualified HIA memory-success wrapper with a fully verified production runtime containing 103 native objects. It preserves those objects and adds one existing qualified object, producing a 104-object candidate. The default build continues to use the previously qualified 102-object runtime.

The implementation is tools/build_disk_init_memory_commit_runtime_v1.py. Its input is the completed 103 build and the original memory-commit host qualification, including the saved semantic replay. It assembles the versioned production caller and links immutable native inputs. It invokes no HIA compiler, executes no native subject, and boots no guest.

## Ownership and observable behavior

The old cold caller invokes native_disk_init_memory_admit, tests the complete 64-bit return value, and writes phase 2 in assembly after success. The new caller invokes native_disk_init_memory_commit. That HIA wrapper imports the unchanged memory-admit function and writes startup phase 2 only when its complete 64-bit result equals zero. The original full-width fatal guard remains in the assembly caller.

The wrapper preserves the original nonzero return and complete resulting roots. It adds no write on refusal. A successful publication now occurs before the wrapper returns. This does not establish identical instruction timing, atomic publication, or a concurrent state transition: this path runs on the cold single BSP with interrupts disabled, before PMM startup.

| Root or field | Physical contract |
| --- | --- |
| low | Read-only physical bytes [0, 1048576) |
| extra | Read-only bytes from actual __kernel_end to 0x5df000 |
| startup | Mutable 184240-byte parent beginning at boot_request |
| Startup phase | Eight bytes at offset 48, aliased by runtime_state + 16 |
| Imported provider | Retained native_disk_init_memory_admit, using the same three views |
| Machine ABI | Six argument words, buffer kinds [6, 6, 7], complete-u64 result |

The final ELF binding proves actual root addresses and lengths, full startup initial contents, both cold configuration headers, the preserved namespace bytes, and exclusion of all four active stacks. The 184240-byte startup parent is checked against actual loaded bytes, including its zero-filled extent. The 122880-byte system context remains identical to the prior cold paging configuration. Neither ELF image is edited for validation.

## Existing component qualification

The input host campaign has 199 recorded coordinator observations: 61 real-provider cases and 138 instrumented-provider cases. It also records 51 direct observations of the unchanged provider and eight compiled incorrect owners, for 258 explicit historical HIA entry invocations. Twelve real cases succeed; two repeated calls are refused. The complete-root reader checks 837493200 bytes and 48000 guard bytes from saved allocations.

The original component consists of six objects, eleven ordinary ABI records, and five relocations. Its unchanged prelink gate admits those six objects with capacity 24. Five objects are copied byte-for-byte from the original memory-admit graph; the sixth is the wrapper. The wrapper has two ABI records and one imported call. This component gate is not a unified admission claim for the complete mixed-profile 104-object runtime.

Every composition and verification invokes the original host replay CLI in an independent process:

~~~sh
python3 -I -S -B tests/test_disk_init_memory_commit_v1.py --verify-report HOST_REPORT
~~~

That reader checks all saved roots and guards, all eight incorrect variants, and all nine native component reports. It permanently forbids execution inside its own process. The composer compares the complete recomputed result with the saved replay and captures stdout, stderr, return code, reader identity, Python identity, and report identities. The execution prohibition does not escape into the linker process.

The retained component source collector includes repository modules loaded in its Python process. Its unchanged qualification therefore runs in the original standalone reader context. Importing the complete runtime first would expand that historical component source set; no old manifest is padded or rewritten to compensate.

## Object and metadata preservation

The original 103 object paths, byte hashes, and order form an exact prefix of the new inventory. The composer matches all five retained memory providers to their actual inventory positions. It checks their source bytes, object bytes, complete ordinary ABI records, and text hashes against the original component copies.

The original 101-object native binder continues to bind its objects in both final ELF encodings. The two retained configuration objects are bound by their unchanged complete-text and metadata checkers. Relative text ordering and disjointness are checked together with all other retained objects.

The wrapper has one R_X86_64_PLT32 relocation. Its complete text is reconstructed using the actual final address of the retained memory-admit export. The displacement, import target, relocation opcode, addend, and full loaded text are checked. The algorithm is a whole-function derivation of the existing callback-dispatch binder; ten explicit replacements have a complete inverse to that function.

| Metadata section | Required content |
| --- | --- |
| Every original .hia.* section | Prior size, type, flags, alignment, and complete bytes |
| .hia.anon_config | Unchanged anonymous configuration ABI |
| .hia.paging_config | Unchanged paging configuration ABI |
| .hia.memory_commit | Complete two-record wrapper ABI, including its provider import |

Three sealed object descriptors select the added sections before the original ordinary-ABI catch-all. The linker script has a complete textual inverse to the unchanged original. Both final ELF encodings retain all metadata, including nonloaded sections; no import record is discarded to make an older gate accept the candidate.

The bootcall aggregate retains its three contributors, 2656 bytes, eight records, and five external calls. Its declared input inventory advances from 103 to 104. The timercall inventory remains 99. Neither profile's original semantic claim is expanded.

## Caller and stack proof

tools/disk_init_memory_commit_binding_v1.py versions the affected caller checks. It preserves complete original validator bodies through explicit source inverses and leaves the originals unmodified. The memory call changes target; the other 24 original direct-call targets and both configuration calls remain unchanged, for 27 assembly call sites.

The memory-start handoff contains no assembly phase-2 store. Its proof records an empty phase-store byte sequence, zero assembly phase-store bytes, and the complete memory-commit call binding. The paging proof uses a memory-commit cold schema so that phase ownership cannot retain the old label.

All four original stack provers run against the actual final images:

- Boot: the wrapper, imported memory-admit provider, and both configurations must be reachable in the real call graph.
- Fault: the original HIA fault publication path remains bound.
- Syscall exit: the retained exit and callback-observe paths remain bound.
- Callback finish: the retained callback completion path remains bound.

All proofs cover 104 native regions and enforce their original budgets. Standalone analysis of the six-object component does not substitute for these final-image proofs.

## Reproduction

Use a fresh absolute output directory outside the checkout and a task-owned temporary directory. Preserve failed attempts under their original names.

~~~sh
mkdir -m 700 /absolute/task/memory-commit-temporary
TMPDIR=/absolute/task/memory-commit-temporary \
python3 -I -S -B tools/build_disk_init_memory_commit_runtime_v1.py \
  --baseline-report /absolute/runtime103/report.json \
  --component-report /absolute/memory-commit-native/report.json \
  --component-replay-report /absolute/memory-commit-native-replay.json \
  --output /absolute/task/memory-commit-runtime
~~~

A completed report has schema heptakernel.disk-init-memory-commit-runtime-build.v1 and status BUILT. The genuine six-object production report is recorded separately as component_native_report; the host report remains component_report.

~~~sh
TMPDIR=/absolute/task/memory-commit-temporary \
python3 -I -S -B tools/build_disk_init_memory_commit_runtime_v1.py \
  --verify-only /absolute/task/memory-commit-runtime/report.json
~~~

Verification recursively admits the unchanged 103, 102, and 101 ancestors against their own images. It replays the component, rereads inputs and artifacts, binds every text region and metadata section, recomputes caller proofs, and runs all four stack provers. This is extensive data verification even though no native object is recompiled and no guest is executed.

The matching production provider, runner, semantic observer, and refusal controls are separate gates. A BUILT report has runtime_qualified=false, guest_executions=0, default_runtime_installed=false, and full_linux_acceptance="HOLD". Actual guest observations and future default-entry adoption require their own completed, separately identified evidence.
