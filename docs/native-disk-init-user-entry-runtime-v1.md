# Runtime105 initial user-entry HIA composition

The opt-in runtime105 builder composes the qualified ordinary HIA user-entry
state owner with an intact runtime104. It appends one compiler-produced object
and preserves all 104 previous objects, original metadata sections and native
text bindings. Its separate `.hia.user_entry` section holds the new ABI.

The actual bootstrap calls the owner with stage 0 after successful native timer
activation. HIA writes phase 11 and increments the complete entry counter. The
bootstrap then passes the original initial frame to `native_enter_user`. If that
terminal unexpectedly returns, a stage-1 HIA call publishes phase 14 and returns
the original fatal status 1 before branching to the unchanged fatal handler.

The boot-source derivation has exactly two reversible edits. It preserves every
original data/BSS declaration and all 27 existing transport calls, and introduces
two explicit HIA calls. The binary binder checks actual RIP-relative roots,
complete 64-bit success guards, stage selectors, linked call targets, original
initial-frame address, and the real PT_LOAD bytes of both ELF forms. The timer
transport retains its original arguments and full-width success check.

The builder runs the original runtime104 recursive verifier and the complete
component saved reader in separate processes. It then reuses the existing
boot, fault, syscall-exit and callback stack analyzers on the complete 105-object
image with their original capacities and margin policy. The prior cold-memory,
paging, anonymous-header and all unaffected transport proofs are retained.

## Reproduction

First finish the original runtime104 build and the native component qualification
described in [the component contract](native-disk-init-user-entry-v1.md). Then:

```sh
make -f tools/disk_init_user_entry_runtime_v1.mk build-user-entry-runtime105 \
  USER_ENTRY_BASELINE=/absolute/runtime104/report.json \
  USER_ENTRY_COMPONENT=/absolute/user-entry-native/report.json \
  USER_ENTRY_OUTPUT=/absolute/runtime105
make -f tools/disk_init_user_entry_runtime_v1.mk verify-user-entry-runtime105 \
  USER_ENTRY_OUTPUT=/absolute/runtime105
```

Use fresh output directories outside the source checkout. Failed output and
diagnostics are retained; a retry must use a new directory. The composition
performs zero HIA compilations and zero guest executions because it reuses the
exact qualified compiler objects. A successful result is `BUILT` with
`runtime_qualified=false`. Complete guest qualification and default adoption
require their own exact-image observations. The default Makefile is unchanged;
whole-Linux acceptance remains `HOLD`.

## Exact-image guest qualification

The separate provider uses the runtime105 schema and its actual linked image.
The runner preserves the complete runtime104 runner through an explicit
whole-source inverse. The early-refusal observer retains its complete body;
the memory-commit observer retains its complete body with the declared object
count changed to 105. Their original global helpers remain the same objects,
except for the explicitly changed provider schema. No prior runtime report or
validator is relabeled or replaced.

The runner executes the unchanged four workload families: 12 disk-init cases
and four each for anonymous memory, mprotect and usercopy. Across that exact
24-case matrix, the new observer requires phase 11 and the complete 64-bit
entry counter equal to 1 for all 16 positive cases. All eight pre-entry refusals
must retain their original earlier phase and an entry counter of 0. It reads
the actual 512-byte runtime allocation from the hash-identified guest dump and
retains every existing complete-state and immutable-text observation.

```sh
make -f tools/disk_init_user_entry_runtime_v1.mk qualify-user-entry-runtime105 \
  USER_ENTRY_OUTPUT=/absolute/runtime105 \
  USER_ENTRY_QEMU=/absolute/pinned-qemu-wrapper \
  USER_ENTRY_QEMU_BINARY=/absolute/pinned/qemu-system-x86_64 \
  USER_ENTRY_GUEST_OUTPUT=/new/absolute/runtime105-guests
```

The retained runner requires the pinned QEMU 10.0.13 binary and real `mke2fs`,
`debugfs` and `e2fsck` on PATH. A `--smoke` run is explicitly developmental and
cannot qualify the complete matrix. Independent `--suite` executions may be
aggregated through `--aggregate --execution REPORT` repeated for the exact
24 unique captures. Aggregation replays every semantic observer with process
and subject execution denied; it adds no guest execution credit.

The new phase/count observations infer the initial HIA call from bound image
instructions and actual final state. They do not claim an instruction trace of
the internal call. The native component covers stage 1, but normal guest
workloads do not force `native_enter_user` to return: unexpected-return guest
qualification remains false. None of these bounded receipts closes general
Linux process creation, scheduling, SMP or full Linux acceptance.
