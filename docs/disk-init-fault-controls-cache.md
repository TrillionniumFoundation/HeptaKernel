# Verified cache for the HIA fault-controls candidate

`ensure_disk_init_fault_controls_runtime.py` makes the complete 102-object
candidate reusable through a serialized, immutable build cache. Each fresh
build receives an explicit original101 baseline and its qualified kernel
compiler. A separate verifier process must accept the resulting candidate
before the cache selects it. Every subsequent cache hit runs the same complete
candidate and original-baseline verification again.

## Use

The original101 report must retain its source, object, image and tool graph.
The compiler directory must contain all seven artifacts and the qualification
report required by the existing kernel compiler lock.

```sh
make -f tools/disk_init_fault_controls_cache.mk \
  disk-init-fault-controls-cache \
  FAULT_CONTROLS_BASELINE_REPORT=/absolute/original101/report.json \
  FAULT_CONTROLS_COMPILER_DIR=/absolute/qualified/kernel-compiler \
  FAULT_CONTROLS_CACHE=/absolute/runtime102-cache
```

After successful publication, the cache exposes `report.json`, `kernel.elf`
and `kernel-multiboot.elf`. All three stable links select the same revision
through `current`. Exact compiler identities, the original baseline report,
all candidate source inputs, the builder, cache wrapper, JSON reader and process
cleanup helpers are part of the request identity.

A saved candidate can also be verified without creating or changing a cache:

```sh
python3 -I -S -B tools/ensure_disk_init_fault_controls_runtime.py \
  --runtime-report /absolute/runtime102/report.json
```

The build form accepts `--force-rebuild` to retain a new revision even when
the previous request matches. Saved-report selection rejects build options.

## Publication and failure behavior

A filesystem lock serializes concurrent requests. Revision paths are fresh,
and failed build or verification logs remain in their original directories.
The previous current revision stays selected if a fresh attempt fails.
An invalid cache hit is retained and followed by a new build and independent
readback; its old existence is never accepted as successful verification.

Before switching `current`, the wrapper checks the complete report's scope,
baseline identity, both image pathnames and image bytes, report immutability
across the verifier, and unchanged request inputs. It rejects foreign cache
markers, unmanaged output files, escaping revision links and conflicting
stable links. Build and verifier processes use the existing owned process-group
cleanup helpers, including timeout and interruption handling.

The final selection is one atomic symlink replacement. The wrapper does not
relabel a guest report, reuse earlier guest execution counts or change the
default runtime profile. Its stable report is still the candidate's original
`BUILT`, runtime-unqualified report.

## Validation

The ten cache-control tests passed, including a real two-process request race.
They use simulated builder processes to test publication and refusal behavior;
they grant zero native or guest execution credit. They cover:

- one build and a fresh verification for each simultaneous request;
- fresh build and cache-hit readback before use;
- build failure, verifier failure and invalidated cached revisions;
- changed report bytes despite a zero verifier exit;
- changed request identities before publication;
- foreign formats, unmanaged files, escaping current links and conflicting image links;
- wrong baseline, image path and unsupported execution or acceptance claims;
- immutable saved-report verification without creating a cache.

```sh
make -f tools/disk_init_fault_controls_cache.mk \
  disk-init-fault-controls-cache-unit
```

The first real cache build on ai395 also completed with authoritative process
exit code 0. It used the retained runtime101 report and the locked kernel compiler
to build and independently verify a new runtime102 revision. Its launch and
terminal-state identifiers are retained in
[the execution summary](../validation/fault-controls-cache-20261226/summary.json).
The second real request completed with status `VERIFIED` and exit code 0.
It retained the exact first report (3,245,702 bytes, SHA-256
`8bec5cefee810a03fb96619c7c43de76366b5c72c32eed1b5c5faba357102c5e`),
one revision and one independent cache-hit verification directory. The recorded
verifier command, its zero exit status and complete output are committed with
[the final image readback](../validation/fault-controls-cache-20261226/actual-readback.json).
The linked ELF64 and executable ELF32 match the earlier runtime102 image hashes
`c849ce002771e142fe9fdc248d4b863000af762920db2e3436f7dfa82eec57b3`
and `11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
These two cache invocations supply no additional guest execution credit.

## Default-runtime integration

This explicit cache is an additional entry point. The existing main Makefile
continues to select its existing profiles. Default promotion still requires
candidate-aware consumer/report-role binding and the complete current consumer
and guest matrices. The eight-case fault campaign establishes the actual
capture/publication/stop chain and two normal syscall regressions; it does not
substitute for those remaining matrices or full Linux acceptance.
