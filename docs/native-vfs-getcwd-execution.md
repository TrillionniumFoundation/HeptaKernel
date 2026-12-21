# Bounded native execution of fixed-root getcwd

This sidecar qualifies the already authored `native_vfs_getcwd` owner on ordinary,
accessible host arrays. Its only successful pathname is `/`; the raw return is
**2**, including the NUL. The implementation adds an opt-in execution harness and
offline contract tests. Its separately completed ai395 campaign on published,
frozen `14f71c9e1d02243b6ab8fa4814fdc33898988d33` passes 4,651 actual HIA native
calls. These actual executions are not inferred from offline fixture counts.

The harness records exact input bytes rather than inferring a Git revision from a
workspace copy. The completed execution retains exact source, object, linked and
loaded-text identities, complete-root/canary observations and saved-trace replay.
A separate reader rehashes all 132 artifact members and replays the saved bytes
with native entrypoints disabled. Replay adds zero native calls and does not
constitute an independent semantic proof. See the
[source-bound execution receipt](../validation/native-vfs-getcwd-20261221/native-execution.json).
This qualification changes no runtime gate, dispatch source, existing getcwd
owner or Linux reference test, and credits no guest syscall execution.

## Entry points and opt-in boundary

Run these from the repository root. They work with isolated Python, without site
packages or bytecode writes:

```bash
python3 -I -S -B tests/test_x86_vfs_getcwd_native.py
python3 -I -S -B tests/test_getcwd_native_contract.py -v
python3 -I -S -B tests/test_getcwd_contract.py -v
python3 -I -S -B tests/test_x86_vfs_getcwd.py -v
python3 -I -S -B tools/author_x86_vfs_getcwd.py --check
python3 -I -S -B -O tools/author_x86_vfs_getcwd.py --check
```

The first command checks source binding and the finite independent oracle,
prints an offline summary, and creates no output directory or native artifacts.
Importing the harness or support module performs no compilation, linking, CDLL
loading or owner invocation. Running the support module directly only imports its
offline definitions. Both modules set the repository import paths explicitly, so
their direct entry points also work from a different current directory.

Compiler or output options without `--native`, and incomplete native options, are
CLI errors. There is no implicit compilation or prebuilt-library bypass. For the
parent's later authorized native run, use a fresh output directory:

```bash
python3 -I -S -B tests/test_x86_vfs_getcwd_native.py --native \
  --core-compiler /absolute/path/to/locked-core-compiler \
  --views-compiler-dir /absolute/path/to/qualified-link-views-compiler \
  --output /absolute/path/to/fresh-getcwd-native-evidence
```

Native mode requires Linux x86-64 and 64-bit pointer/length words. It rejects
`python -O` and `-OO` before creating output or importing native dependencies:
the reused compiler, ELF, admission and transport helpers contain assertions.
Default offline checking still works under optimized Python. New harness checks
use explicit `require` failures.

## Bound source, compiler and admission

The HIA source pin is
`725710b924ec4413d9c1dbe38a11583b5802d6ad0fcec12855bdbea9b999d671`.
The existing deterministic author and source-support binding are reused. The
harness also checks the JSON's `expected_native_record`, machine argument order,
closed graph and retained `runtime_qualified=false` / `full_linux_acceptance=HOLD`
scope.

| Native ABI field | Required value |
| --- | --- |
| Export | `native_vfs_getcwd` |
| Roots | `saved:readbuf` 128 bytes; `user:mutbuf` 4096 bytes |
| System V argument words | saved address, saved length, user address, user length |
| Parameter kinds | `[6, 7]` |
| Result kind / machine result | `1` / full `u64` in `rax` |
| Effects / kind / ordinary contract | `14` / `2` / `1` |
| Register words / external calls | `4` / `0` |
| Objects / ABI records / external relocations | `1` / `1` / `0` |
| Selected native gate | unified 24-object gate; capacity `24` |

`bootstrap_hia_link_views.validate_compiler` checks the views compiler's existing
bootstrap receipt, four identical compiler binaries and candidate source files.
The harness rereads their complete identities at the end. The core executable
must match **`compiler_sha256`** from `compatibility/hia-toolchain-lock.json`;
the separate `B1_B2_B3_sha256` field is not an accepted substitute.

`build_hia_vfs_linked_io.compile_twice` compiles the exact source twice with empty
PATH, retaining both stdout and stderr files. Complete object bytes must agree.
The harness checks the returned compiler identity, source identity, count, object
text, ABI fields and ABI symbol index before admission.

Admission uses the actual `build_hia_linux_vfs_dispatch.admit_and_link` path with
one object and its expected digest. That helper runs the unified native prelink
gate and links the same sealed memfd object bytes. The sidecar checks the gate's
capacity, profile, object/record/relocation totals, order, seal mask, exact binary
answer, workspace extent, bundle bytes, gate compiler identity and locked gate
source/object/text receipt. It retains gate artifacts and rereads them at the end.
The generic link observer receives no trial vectors, and its owner observations
must be empty. It therefore adds zero getcwd owner calls.

The dedicated loader requires complete object `.text` to equal complete linked
`.text`, checks the export offset, and compares the entire loaded text at its
relocated address. It sets exactly
`[ctypes.c_void_p, ctypes.c_size_t] * 2` and `ctypes.c_uint64`.
The original pathname-stat loader is not reused because it hardcodes three roots.
The existing generic `test_x86_vfs_path_stat.invoke` array/canary transport is
reused. Loaded text and the original object/library files are reread after replay.

## A priori fixtures, complete roots and canaries

The unchanged `test_x86_vfs_getcwd.expected` byte-array oracle supplies expected
results before each native invocation. A complete pure preflight runs before
loading the owner. Its fixture inventory pin is
`85d258c916294beb31a078289bbc3f498a0424dfdeb8b3427f6bfe91f899487a`.

| Signed result | Fixtures | Required observation |
| --- | ---: | --- |
| `2` | 4,281 | `/\0` at the admitted offset; complete saved root and all other user bytes preserved |
| `-EFAULT` (`-14`) | 58 | Both complete roots preserved |
| `-ERANGE` (`-34`) | 108 | Both complete roots preserved |
| `-ENOSYS` (`-38`) | 144 | Both complete roots preserved |
| `-EINVAL` (`-22`) | 60 | Both complete malformed-shape roots preserved |
| Total | 4,651 | Exactly one four-word owner call per fixture |

Short, oversized and empty logical roots use real accessible backing arrays;
they test component extent rejection, not inaccessible pointers. The transport
allocates separate roots and a 32-byte prefix and suffix for each. All **128
canary bytes per fixture** are checked against their a priori patterns, even if
an observer reports identical but incorrect before/after canaries. Across the
complete campaign this is **595,328 canary bytes** and **8,562 authorized output
bytes**. Each complete campaign compares **19,631,358 root bytes**, including
the actual lengths of malformed fixtures.

The call wrapper counts invocation attempts at the owner boundary, returned
owner calls, retained observations and validated trials separately. It rejects
wrong argument shapes/lengths, skipped calls and a second owner entry within a
trial. A successful report requires each of these totals to be 4,651. A rejected
comparison still counts the attempted and returned call. A transport failure
before owner entry counts no owner call; an exception at the call boundary
retains an attempt without a returned call. These counters describe host call
boundaries, not instruction tracing.

Successful build accounting separately identifies two subject compiler
invocations, one gate compiler invocation and one prelink-gate call. Those are
not getcwd trial calls. Partial build failures retain their stage evidence and
do not claim completed build counts.

## Evidence, replay and failures

Each fixture writes and flushes an ordered `input` event before invoking the
owner, then a `result` event before any comparison can reject the observation.
`calls.jsonl.gz` contains complete hexadecimal input/output blobs for both roots,
the raw 64-bit return, refusal classification, expected result/phase, all four
before/after canaries and cumulative owner counts. Successful evidence has
9,302 events, including every refusal. An exception during transport adds an
`error` event and identifies when output roots are unavailable.

Replay regenerates the pinned fixture inventory, requires exact original order,
group, label and input bytes, and recomputes expectations from the saved inputs.
It rejects missing, extra, duplicated, reordered or modified evidence and checks
all output bytes, canaries and call totals again. Replay performs **zero additional
native calls**. It explicitly uses the **same oracle**; it is not a second
independent semantic proof.

| Artifact | Contents |
| --- | --- |
| `report.json` | Final status, preflight, build/loading evidence, campaign/replay totals, scope and failure details |
| `calls.jsonl.gz` | Ordered complete input, output, canary and result evidence, including partial failures |
| `native/report.json` | Compile/admission report; its identity is bound across execution |
| `native/inputs/` | Repository-relative copies of source, ABI, authors, harness/tests/docs, imported repository Python modules, declared repository path inputs, compiler locks and prelink predecessor inputs |
| `native/objects/` | Exact source, both compiler stdout/stderr pairs and the agreed object |
| `native/admission/` | Gate source/object/library, compiler logs, bundle, answer, workspace and linked owner library |
| `artifact-manifest.json` | Paths, lengths and SHA-256 identities for retained files, reread before publication |

The input snapshot includes the transitive repository modules loaded by reused
helpers, their declared path inputs, views bootstrap inputs and both unified
gate profiles' preserved predecessors. This may retain broader dependency
sources; it does not execute their campaigns or claim their qualification.
The final verification requires the same repository input set and rereads both
live and archived bytes, compiler qualification inputs, host tool identities,
native artifacts and loaded owner text. The manifest excludes only the outer
report and itself to avoid self-reference; the outer report records its identity.
The nested build report is included.

Any caught build, comparison, replay or final-readback failure propagates to a
nonzero process exit. Reports stay `FAIL`, complete observations already obtained
are retained, and the manifest covers available partial outputs. An existing
output directory is never reused. Fatal host signals, inaccessible memory,
unbounded malicious code and concurrent mutation of a supposedly frozen checkout
are not fault-containment features of this in-process harness. Run it on the
parent's stable snapshot with accessible, disjoint backing roots.

## Offline checks and retained boundary

The new contract suite mocks compiler processes, admission, CDLL and trial
invocation. It checks explicit opt-in and isolated entry points; optimized-mode
rejection; exact ABI/symbol binding; both compiler outputs; admission shape and
seals; full object/linked/loaded text; all original and archived readbacks;
four-word argument transport; full-root and canary corruptions; exact attempt,
return and validation counts; replay tampering; complete manifests; and retained
partial failures. One transport test calls an ordinary Python callable over
ctypes-owned arrays to check the generic helper's two-root argument layout.
No test compiles, loads or invokes target native machine code.

The implementation-time isolated offline runs passed **27 new harness contract
tests**, **17 existing source contract tests** and **9 existing independent oracle
tests**, for **53 methods** in total. The source-contract count includes the
parent's isolated-entrypoint repair. The deterministic author passed both normal
and `-O` checks with the source pin above. The harness default entrypoint passed;
the new tests also exercise direct entrypoints from `/`, reject native mode under
`-O` and `-OO` without creating output, and verify that optimized offline mode
still works. These receipts are exclusively offline evidence.

This provides no guest execution, external Linux getcwd reference, dispatch or
saved-result publication, usercopy fault recovery, process-specific cwd, chdir,
mount handling or runtime integration. `runtime_qualified` remains false and
`full_linux_acceptance` remains `HOLD`, including after a future passing native
sidecar campaign. The parent's independent source review, frozen publication,
actual native run and later integration gates remain separate work.
