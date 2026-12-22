# Default-frame PIT owner: native host qualification

This checkpoint contains the actual native build and ordinary-buffer execution
of the additive default-frame PIT authority. The
[component contract](../../docs/native-default-task-authority-pit-v2.md)
defines the exact input roots, interrupt observation, selection semantics and
remaining runtime integration.

## Observed result

| Observation | Result |
| --- | ---: |
| Native compiler invocations | 6, three identical pairs |
| Admitted native objects / ABI records / external relocations | 3 / 17 / 4 |
| Original complete provider objects retained | 2 |
| Complete export stack checks | 13 |
| New PIT stack requirement / fixed reservation | 41,680 / 65,536 bytes |
| Maximum graph requirement / fixed reservation | 53,872 / 65,536 bytes |
| Actual completed native owner calls | 11,779 |
| PIT entries included in those calls | 3,696 |
| Original regression entries included | 7,827 |
| Complete payload bytes compared | 52,601,220 |
| Complete guard bytes compared | 7,383,552 |
| Retained-root uses | 3,080 |
| Offline contract/reader tests | 19 |
| Additional owner calls from saved replay | 0 |
| Guest boots and real hardware interrupts in this checkpoint | 0 |

The original seven exports and all 36 existing function bodies are preserved
exactly. The new PIT function makes native scheduling decisions against the
same protected-state layout, with an explicit interrupt frame and hardware
observation contract. Hardware observations in this host campaign are supplied
data. The result does not qualify a physical task switch or select a new
default runtime.

## Retained files

- [summary.json](summary.json) gives the exact native/host identities, observed
  counts, per-entry calls, stack bounds and remaining integration status.
- [source-manifest.json](source-manifest.json) distinguishes the original native
  execution closure, the host execution closure and later publication files.
- [native-host-raw.tar.xz](native-host-raw.tar.xz) retains every file in both
  original output directories, all native compilation/admission artifacts,
  complete source copies, complete case inventory, compressed root journal,
  original command streams and the added Make entry-point checks.
- [archive-members.json](archive-members.json) records every retained member's
  byte length and SHA-256. The archive is reopened and every member compared
  byte-for-byte with its original source before publication.
- [archive-readback.json](archive-readback.json) records the completed full
  archive verification and archive identity.

The original native build is preserved under the archive member prefix
`build/default-task-authority-pit-v2-637657-r1/`; the host execution is under
`build/default-task-authority-pit-v2-host-637657-r1/`. The standalone native
readback, original offline/native/saved-replay stdout and stderr, and the
publication Make checks have their original names under `build/`.
The `delivery-source/` members contain later Makefile/documentation additions;
they are not inserted into or credited to the earlier source-bound reports.

The original reports retain their absolute execution paths. They are not
rewritten to imply execution at a different checkout or under a later source
identity. Byte-level archive verification requires no compiler or native
execution. Reproducing the original strict saved verifier requires its retained
external qualified compilers and original path layout; a fresh execution uses
the normal component commands with a new output root.

## Commands and scope

```sh
make default-task-authority-pit-v2-all \
  PIT_V2_ROOT=build/default-task-authority-pit-v2-fresh \
  PIT_V2_CORE_COMPILER=/absolute/path/to/core/native-compiler \
  PIT_V2_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-compiler
```

The fresh aggregate performs source and offline checks, compiles the three
objects twice, executes the entire native host campaign, and replays the saved
records. Its target output directories must not already exist. The retained
current workspace was separately checked using the source and saved targets:

```sh
make check-default-task-authority-pit-v2-source
make verify-default-task-authority-pit-v2-saved \
  PIT_V2_NATIVE_REPORT=build/default-task-authority-pit-v2-637657-r1/report.json \
  PIT_V2_HOST_ROOT=build/default-task-authority-pit-v2-host-637657-r1
```

Actual privileged observation, IRQ acknowledgement/rearm, selected frame/root
return, physical leases, full default syscall composition and a fresh selected
image campaign remain separate gates. This checkpoint adds no actual IRQ,
Linux syscall, fork/clone, resource-reclamation or default-runtime credit.
Full Linux acceptance remains **HOLD**.
