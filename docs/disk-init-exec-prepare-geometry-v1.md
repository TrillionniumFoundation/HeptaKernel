# Scalar geometry for the joined exec preparation owner

`native_disk_init_exec_prepare_geometry_v1` is a five-word HIA Core predicate
for the proposed caller of the complete eighteen-object preparation graph. Its
arguments are `raw`, `context`, `workspace`, `stack_top`, and `callback_rsp`.
It returns zero on acceptance and the full `u64` representation of `-EINVAL`
on refusal. The predicate never dereferences any supplied address.

The exact joined owner lengths are 160, 122880, and 522800 bytes. The runtime
linker places writable owners in `[0x400000, 0x5df000)`. The syscall allocation
is 262144 bytes. Each external owner base and the stack top must be aligned to
16 bytes, and every complete owner must fit in that writable arena. The HIA
predicate checks bounded bases before calculating endpoints, so an unsigned
wrap cannot turn an invalid endpoint into an admitted interval. Adjacent
half-open intervals are allowed.

The raw frame is intentionally inside the top 160 bytes of the syscall stack.
It must equal `stack_top - 160`. The current capture synthesizes five words and
saves fifteen GPRs. Its callback call adds an eight-byte return address; the
callback saves six GPRs and reserves another eight bytes for alignment. Its
pre-native-call RSP is therefore `stack_top - 224`. The predicate requires that
exact value. It rejects context/workspace overlap and any overlap of either
external owner with the entire syscall stack. Rejecting raw/stack overlap
would reject the actual callback's valid capture layout.

## Reproducible native check

Restore the original selected Core, kernel, views, disjoint and user-views
profiles with `tools/restore_hia_selected_runtime_toolchains_v1.py`. Then run:

```sh
python3 -I -S -B tools/build_disk_init_exec_prepare_geometry_v1.py \
  --toolchain-root /absolute/selected-tools --output /absolute/geometry-build
python3 -I -S -B tests/test_disk_init_exec_prepare_geometry_v1.py \
  --build /absolute/geometry-build --output /absolute/geometry-native
```

The builder reruns the complete original selected receipt admission, retains
both empty-PATH compiler streams, requires identical native ELF objects, checks
the export and undefined-symbol inventory, and compares the original and
linked `.text` bytes. It binds the joined ABI, arena ABI, actual callback debt
policy, linker and assembly as source inputs. The build command does not load
the generated library.

The separate native driver compares the real scalar function with an
independent Python oracle that sorts arbitrary-precision intervals. The
campaign covers all six owner permutations at both arena endpoints, touching
intervals, seeded valid placements, every single-bit mutation of every scalar,
boundaries, and seeded 64-bit values. It retains the arguments, expected value
and actual return for every invocation in `cases.jsonl`.

`--negative-control omit-frame-binding` and
`--negative-control omit-owner-separation` are explicit builder options for two
bounded incorrect HIA variants. Run the same native driver against each fresh
build and retain its nonzero exit and counterexample. A control build only
reports `BUILT`; it never represents semantic admission.

## Retained 2026-12-31 result

The admitted original Core compiler
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`
compiled each of the three HIA editions twice. Each pair was identical and
each linked library preserved the original object text.

| HIA edition | Actual native calls | Original oracle result |
| --- | ---: | --- |
| Canonical geometry | 51,273 | PASS: 4,039 accepted, 47,234 refused |
| Omit frame binding | 2 | Refused: stale raw frame returned zero |
| Omit owner separation | 3 | Refused: context/workspace alias returned zero |

The two controls retain the same exact test driver and oracle. Their failure
reports contain the actual five scalar arguments and expected full-width
`-EINVAL` value. Evidence under
`validation/exec-prepare-geometry-20261231-a10c/` retains all six compiler
invocations, linkage, command streams, reports and the complete per-call case
ledgers. These results concern the scalar predicate only.

## Follow-up process accounting correction

The original six compiler invocations and 51,278 total native calls remain
bound to the original builder and unchanged evidence archive. The later builder
uses `Popen` to distinguish launch attempts from successfully started
processes, including a recorded PID; this changes process accounting and log
retention, and does not rewrite the earlier reports.

The separate regression under
`validation/exec-prepare-geometry-launch-20261231-a10c/` adds one real admitted
Core compilation whose output is byte-for-byte identical to the original
geometry object. A missing executable records one attempt and zero started
calls. A Python fixture starts, emits both stream markers, then times out and
is killed and reaped; it is explicitly not a HIA compilation. This follow-up
executes no generated geometry subject or guest and does not repeat the native
matrix.

## Scope of the result

This component checks scalar geometry. It cannot authenticate allocations,
page mappings, permissions, owner identity, exclusive workspace access or
lifetime. It does not exclude every other resident runtime root or the other
three stack allocations. Those remain obligations of a future checked static
allocation and caller binding. The scalar values passed to this predicate
must also be the values subsequently used by the joined owner.

No caller, image or runtime selector is changed here. The complete pathname
graph is not executed by this test; the native calls execute only the pure
scalar predicate. Its existence does not prove the whole callback stack
margin: that requires the actual future caller and linked image, including all
reachable calls and frames. Live image publication, guest execution, runtime
qualification and full Linux acceptance remain outside this component.
