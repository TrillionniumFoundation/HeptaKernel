# Linux LCM v2: original-tool native and audited replay evidence

The first complete build, native campaign and audited saved replay **passed**.
All 129 frozen inputs, totaling 1,620,466 bytes, remained unchanged. The original
four-entry HIA source is still 12,355 bytes, SHA-256
`46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995`.
This qualifies a scalar component; default runtime adoption remains false and
full Linux acceptance remains **HOLD**.

## Actual execution

| Check | Observed result |
| --- | ---: |
| Complete compiled HIA modules | 44 |
| Original compiler attempts / successes / failures | 132 / 132 / 0 |
| Original native gate calls | 44 |
| Export stack proofs | 176 |
| Maximum required stack | 15,232 bytes |
| Ordinary correct HIA calls | 29,760 |
| Actual incorrect-module HIA calls | 43 |
| HIA attempts and returns, each | 29,803 |
| Original-C attempts and returns, each | 29,803 |
| FFI attempt/return events | 119,212 |
| Sealed HIA / original-C libraries | 44 / 1 |
| Correct numeric32 rows requiring full-C-result projection | 5,554 |
| Saved corruption controls | 136: 81 row + 55 event |
| Audited saved static decoder attempts | 88 |
| New target calls, compilers or library loads during replay | 0 |
| Guest executions | 0 |

All three outer processes exited 0 with empty stderr. Observed durations were
52.397384964 seconds for build, 123.766634330 seconds for native execution and
complete checking, and 22.903904363 seconds for audited replay. Commands,
environment overrides, PIDs, process records and streams are retained. These
are observations of this host, not a performance benchmark.

Correct ordinary LCM exports require 12,640 stack bytes each; correct
`lcm_not_zero` exports require 15,088 each. Every export in every wrong module
also passed the unchanged 65,536-byte original stack policy.

## Preserve full C results; project only the comparison

All HIA entries receive two raw unsigned 64-bit words and return a full u64.
All four actual C prototypes are `unsigned long, unsigned long -> unsigned
long` in LP64, with real `ctypes.c_ulong` arguments and return type. Numeric32
inputs are selected at the caller boundary. The wrappers never narrow them or
their result.

| HIA entry | Ordinary | Wrong | Calls on each side | C comparison |
| --- | ---: | ---: | ---: | --- |
| `native_linux_lcm32_v1` | 7,216 | 13 | 7,229 | Low32 of separately retained full C return |
| `native_linux_lcm64_v1` | 7,664 | 18 | 7,682 | Full C return |
| `native_linux_lcm_not_zero32_v1` | 7,216 | 6 | 7,222 | Low32 of separately retained full C return |
| `native_linux_lcm_not_zero64_v1` | 7,664 | 6 | 7,670 | Full C return |

The C observation and FFI event retain the complete LP64 value. The verifier
checks that full value before comparing the defined projection with HIA.
**It never masks an observed HIA result to force a match.**

For the actual ordinary observation at index 9, inputs `(2, 4,294,967,295)`
produced **8,589,934,590 in C** and **4,294,967,294 in HIA**. The matching
`lcm_not_zero32` observation at index 14,889 retained the same results. All
5,554 projection-required rows were checked individually. Across all calls,
12,033 actual C returns and 6,481 HIA returns exceeded `UINT32_MAX`; these
totals include wrong-subject calls where applicable.

Numeric32 is a numerical projection of a real LP64 run. No ILP32 ABI,
efficient-FFS branch, dynamic static-key path, constant specialization or
exhaustive physical two-word domain is claimed. This interface has no buffers,
alias fixtures, protected-memory claims or retained mutable state.

## Original source and incorrect subjects

The Linux commit is `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The dedicated lock binds 20 complete original files and four unchanged regions
totaling 848 bytes: `swap`, the selected `gcd` fallback, `lcm`, and
`lcm_not_zero`. The three function definitions total 762 bytes. The actual
configuration is LP64 with `CONFIG_CPU_NO_EFFICIENT_FFS=1`.

The final C pair consists of two byte-identical 13,616-byte libraries, four
declared exports, no undefined symbols and no `DT_NEEDED`. SHA-256:
`f48bf20a6ce3fe10fb2e4d842ce781bbd39bb121c2c0ccacda2d055b18c67831`.
The 70-input reference closure, exact bridge, type assertions, compiler/tool
identities, sources, dependencies and environment are retained. Preliminary
and final pairs account for four actual C compilations and fourteen GCC driver
processes, with zero C compilation failures. Preliminary C evidence does not
replace the final pair.

All 29,760 old labels, their order and 332 repeated entry/raw-pair rows remain.
Complete original/adapted row digests and actual selected-pair inventories are
retained. The old HIA, author, oracle, corpus, mutation data and text model were
not changed.

All 42 original returning mutations were retained: 24 ordinary LCM, 12
`lcm_not_zero`, two private GCD and four private divider changes. Each complete
module preserves seven functions, changes its declared function and preserves
the other six bodies byte-for-byte. A private-provider mutation can affect
several exports; unchanged caller bytes do not imply unchanged semantics.

Each wrong module was compiled and called with its distinguishing witness,
paired with the correct C function. The added wide-return subject produced the
full **4,294,967,296**, while C returned **0**. The receipt contains every wrong
HIA/C result, witness, argument list and declared changed function. There were
no failed HIA compiler attempts; all 132 actual attempts are retained separately
from completed-module counts.

## Complete observations and the replay boundary

One isolated worker retained every actual argument, signature, full result and
before/after sealed-library binding. Entire files and loaded text were checked
around each call. All descriptors stayed live until cleanup. A separately
flushed journal records every FFI attempt and return. The exact worker command,
parent/PID relationship, 900-second timeout, process-group cleanup and complete
output inventory are bound to the final campaign paths and build/reference.

All 136 changed-observation controls were rejected. They cover labels, repeated
stimuli, entries, source variants, missing/extra fields, ordered arguments,
carrier types, unsigned results, loaded code identities, library substitution
and FFI events. Dedicated numeric32 controls truncate a wide C result, replace
HIA with the unprojected C result or add a high limb while preserving HIA low
bits. Dedicated not-zero controls reject substitution of the ordinary entry
even though its physical ABI is identical. These are saved-data controls, not
extra target calls or substitutes for the 43 compiled wrong modules.

Audited replay allowed exactly 88 original static decoder calls, two per
module, over complete immutable linked text. The audit completed inactive with
zero rejections. Explicit load/entry guards prohibited new target execution and
loading. The external independent reader separately recomputed all 29,803 HIA
and 29,803 C observations, all 119,212 events and source/function scopes under
a file-only audit. Its first complete actual-record run passed, without new
target, compiler, decoder or library execution.

## Preliminary history remains explicit

The first native-driver transport preflight passed 29,803 synthetic conversion
records, 136 synthetic saved controls, 46 synthetic event probes, six shell
syntax checks and one explicitly labeled Python stand-in for compiler-attempt
auditing. It did not call an original compiler or target.

The original-C provenance suite passed thirteen tests on its first run. The
model suite initially passed fifteen tests; its hash-seed test was blocked by
an external guard rejecting Python `os.posix_spawn` underneath an already
allowed Python-only child. Only that unchanged test was rerun in r2, passing
with both real children. The initial failure, exact guard repair and targeted
success are preserved. This is sixteen combined tests, not a full-suite rerun.

Two external peer source-review assertions also failed: a broad mutation-name
filter mixed a public mutation with private helper mutations, then a check
incorrectly rejected the accurate compiler-completion scope comment. The final
r3 review passed. No qualification input changed, and no target/compiler ran.
Native preparation also records an initial directory-name collision before
any write, followed by using its distinct directory. These external failures
are not native failures. Raw scripts, captures and exact fixes remain retained.

The independent actual-record reader passed its first run. Its exact program,
process/streams and complete report are archived. Final archive/live readback
is supplied in the adjacent independent receipt without rerunning targets.

## One archive, verified transport parts

The logical archive is **15,604,492 bytes**, SHA-256
`093bf54d4e2945fd36f7baca4fb466685a4e2a560dda7aa7eeac46a52113a062`, with **2,783 regular members** and
**104,252,219 logical bytes**. Full member bytes, hashes and modes were
compared with the manifest and live originals. It contains the complete
build/native/replay trees, observations, events, all compiler/gate/stack data,
source snapshots, final/preliminary C evidence, model/source/reader preparation
history, independent observations, original compiler capsule and restored tools.

Publication uses 2 ordered parts of at most 8,388,480 bytes. This is
one archive split without repacking. Actual CLI reassembly was read back and
compared byte-for-byte with the original.

| Part | Byte offset | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `raw-evidence.tar.xz.part-000` | 0 | 8,388,480 | `8edad8d28e833e25c6db8d65c2191d15cfece75489e9ee3db49b329113f488e8` |
| `raw-evidence.tar.xz.part-001` | 8,388,480 | 7,216,012 | `49e19a15f67eadfa7021bbac81ddc993d87833172b96a0b65052f73718475370` |

```sh
/usr/bin/python3 -I -S -B restore.py \
  --parts-dir /absolute/path/to/this/validation-directory \
  --output /absolute/fresh/raw-evidence.tar.xz \
  --receipt /absolute/fresh/reassembly.json
```

The restorer checks exact ordering, part bytes/hashes/modes, the whole archive
identity and rereads its output. `parts.json` and `assembly-readback.json`
retain the contract and actual process. Reassembly performs no compilation or
target execution. All actual evidence roots and member identities are in
`manifest.json`; `receipt.json` preserves the complete outcome and limits.

The saved verifier still binds original compiler/runtime and evidence paths.
Complete artifact retention and successful archive reassembly do not claim
fresh-location runtime qualification. This batch does not boot a guest,
integrate a subsystem, replace the default kernel runtime or close the full
Linux rewrite objective.
