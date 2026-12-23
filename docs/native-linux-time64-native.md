# Native execution of ordinary Linux time64 components

`tests/linux_time64_native.py` builds closed Disjoint-profile HIA time objects,
runs their independent byte-level corpora against actual machine code, and
rechecks the saved observations without loading or executing the subject again.
The shared entry accepts `values`, `arithmetic`, `timeval`, `calendar` and
`predicates`, each with its own source, ABI, independent corpus and reference.

## Build and run

Run these commands from the checkout root with a fresh absolute workspace outside
the checkout. All stages preserve an existing destination rather than overwrite
it. The standalone Make fragment quotes path arguments, including spaces.

```sh
work="$(pwd -P)-time64-work"
make -f tools/linux_time64_native.mk check-linux-time64-native-controls \
  test-linux-time64-values-source TIME64_NATIVE_WORK="$work"
for target in restore-linux-time64-native-tools build-linux-time64-native \
              run-linux-time64-native verify-linux-time64-native; do
  make -f tools/linux_time64_native.mk "$target" TIME64_NATIVE_WORK="$work"
done
```

Tool restoration uses the existing fixed ext2 enumeration capsule and its original
Core/Views/Disjoint verification. It does not bootstrap a new compiler. Existing
qualified tools can instead be supplied with `TIME64_NATIVE_CORE_COMPILER` and
`TIME64_NATIVE_DISJOINT_DIR`; omit the restoration target in that case.

The component selector is `TIME64_NATIVE_COMPONENT=values` by default. An
arithmetic run uses `TIME64_NATIVE_COMPONENT=arithmetic` on the three build,
run and verify targets, with distinct component-prefixed destinations.
The values source target uses the existing pinned-input wrapper, not a recursive
copy of the checkout and its historical validation archives. Arithmetic source
checks enumerate their own 14 inputs. Neither source-only stage counts as native
execution.

## Qualification stages

The builder checks the source/ABI identity, actual export signatures and complete
ordinary ABI records. Two actual Disjoint compiler processes receive the same
source with an empty PATH and must emit byte-identical ELF objects. An additional
Core compiler builds the unchanged ordinary admission gate. The gate admits the
sealed object before GNU ld links it; no Python routine emits subject machine code.

Every exported symbol is bound to the original whole object text and metadata.
The resulting shared object has no external relocation or undefined provider.
The shared ordinary-ELF reader also binds the loader's program headers, dynamic
table, dynamic symbols, string table and lookup table to the checked regions.
It rejects initialization hooks, IFUNC symbols, foreign dependencies, unknown
dynamic tags, substituted symbol addresses and extra or writable executable
segments before host loading. Thirteen offline fixture controls exercise this
boundary without loading the fixture.
The original objdump input, stdout, stderr, arguments and exit code are retained.
All exported call graphs use the existing stack analyzer and unchanged policy:

```text
required_stack = 3 * (complete_body_bound + 8) + 4096
required_stack <= 65536
```

The host runner loads a sealed copy of that exact shared object, checks the mapped
text before and after the campaign, and retains each actual return and every
complete root plus its surrounding guards. Every view-bearing corpus case runs with
aligned and one-byte-unaligned root addresses. Roots remain distinct live ordinary
allocations, including zero-length views. Scalar arguments, buffer bytes, case
ordering, return status, all read-only inputs and refusal preservation are bound
to the independent oracle. A comparison output of -22 is data, not an error return.

Components with only scalar parameters run each case once. Their recorded
alignment label is zero and their external root-byte count is zero. All complete
argument words and direct return data remain bound to the independent oracle.
The calendar component's negative seconds, including -22, are return data.

The call journal distinguishes started calls from completed returns. Empty
campaigns and corpora missing any public export are rejected before loading and
again during saved replay. A partial or failed campaign never receives PASS.
Each successful campaign can be replayed
with `verify`; this rereads sources, tools, artifacts, both original compiler
streams, gate output, complete text, saved decoder output, stack calculations,
the journal and all observations. The recorded compiler must be the exact
qualified executable, both command records must name it with empty PATH, and the
complete admission/link receipt must match the locked gate and retained bytes.
An audit barrier rejects the enumerated subprocess, dynamic-library load,
audited ctypes call, system, fork, spawn and exec events during replay. This is
an audited Python-code boundary, not a general native-code sandbox. Saved
verification adds zero HIA compilations, decoders, library loads or subject calls.

The 17 observer-control tests use synthetic observations, not native subject
execution. They check both aligned corpus projections and reject altered scalar
arguments, results, input/output bytes, either guard, missing/reordered/overlapping
roots, invalid pointers, incomplete decoder coverage and failed reports.
Another 25 replay controls use retained build fixtures and reject empty or
incomplete corpora, invalid argument shapes, substituted compiler identities,
changed compiler commands, absent or contradictory admission receipts, altered
gate artifacts and forbidden execution events. These 42 controls add no subject
execution. The existing stack analyzer's own 27 controls also pass: five accepted
fixtures and 22 rejected fixtures, without executing fixture machine code.

## Recorded values result

The first local campaign on 2026-12-23 verifies all five existing value exports:

| Export | Actual calls |
| --- | ---: |
| `native_linux_ns_to_timespec64_v1` | 602 |
| `native_linux_timespec64_to_ns_v1` | 320 |
| `native_linux_timespec64_validate_v1` | 894 |
| `native_linux_timespec64_compare_v1` | 1,636 |
| `native_linux_timespec64_add_safe_v1` | 984 |
| Total | 4,436 |

These are 2,218 original cases at two alignments. The runner compares 788,978
complete root/guard bytes. All five standalone stack analyses pass, with a maximum
requirement of 14,176 bytes. The independent model suite passes ten tests; the
source suite passes seven tests, 2,218 interpreted vectors and nine semantic
counterexamples. The later saved replay rechecks all 4,436 original calls and adds
no new execution. [The retained evidence](../validation/linux-time64-native-20261223/README.md)
keeps these scopes separate.

## Recorded arithmetic result and strict replay repeat

The checked arithmetic component has three exports and 2,415 cases. Native
execution at two alignments returns 4,830 times: 1,022 normalization calls, 1,904
addition calls and 1,904 subtraction calls. Complete root/guard comparison covers
1,001,665 bytes. The maximum standalone stack requirement is 15,232 bytes. Eleven
model tests and ten actual-HIA source tests pass, including 13 semantic mutation
witnesses. The adapter reports intermediate or normalization overflow explicitly;
it does not claim unchecked-overflow equivalence with Linux.

After strengthening corpus, compiler-command and admission-receipt validation,
both components were rebuilt and executed in fresh R3 directories. All 9,266
actual calls passed, and independent saved replays checked the same observations
without new execution. Each R3 build records 79 source inputs. These final totals
count each component's final campaign once; earlier campaigns and probe calls are
preserved separately rather than added to coverage.

The subsequent R4 campaigns apply the loader-metadata checks to fresh builds of
both components. All 9,266 final host calls and their zero-execution replays pass
again, now with 80 source inputs per build. The retained R4 archive and manifest
record these results without adding repeated calls to functional coverage.

These components operate on supplied values, not clock hardware, kernel timekeeping,
user pointers or syscall dispatch. The stack bounds apply to standalone exports,
not the resident kernel. Clock syscall rows, full Linux gates and default-runtime
integration remain open. Native test agreement is not a proof of full-domain
compiler correctness or whole-kernel compatibility.
