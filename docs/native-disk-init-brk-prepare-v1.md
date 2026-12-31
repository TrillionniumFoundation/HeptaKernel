# Admission before ordinary brk planning

The new native HIA entry joins the existing RLIMIT_DATA admission and the
unchanged heap planner. It has a six-machine-word interface and returns a
private preparation result. The existing state, scalar, admission and planner
source files remain unchanged.

The source author and the independent value campaign pass locally: 865 new
composition cases, 142 inherited admission expectations, and two inherited
model-domain refusals. These counts describe Python value evaluation. The
native build/host/saved-replay commands below are the separate machine
qualification path; their actual reports establish whether a specific build
passed. No backend, finish operation or syscall is performed by this entry.

## Interface

~~~text
native_disk_init_brk_prepare_v1(
    request: readbuf168,
    state: readbuf64,
    output: mutbuf160
) -> private_status_u64
~~~

Each view contributes pointer and length. All three exact full-width lengths
are checked before any payload access. Output must be disjoint from both
readonly views and active native frames. The readonly views may overlap under
the original admission contract, including state equal to request+96.

Request bytes 0..159 contain the original admission capture. The raw requested
break occupies request+160. The separate state64 is the original HIABRK01
record; its absolute byte ceiling retains its original meaning.

| Output bytes | Meaning after private success |
| --- | --- |
| 0..7 | HIABRQ01 magic |
| 8..15 | Disposition: 0 PLAN_READY, 1 MINIMUM_REFUSED, 2 DATA_LIMIT_REFUSED |
| 16..23 | Old break from the original state |
| 24..31 | Full requested break |
| 32..159 | Original complete plan128 for disposition 0; byte-for-byte prior contents for dispositions 1/2 |

Private success is status zero. The result header always contains the old
break. It never presents a planned target as a committed Linux result.

## Call order and refusal preservation

The coordinator admits state/capture first. A minimum or RLIMIT_DATA refusal
publishes only the result header and preserves every plan byte. The caller
can return the recorded old break without calling the planner, finish or
backend. Thus a same-page adjustment or shrink cannot bypass a decreased
byte-granular data limit.

Admission zero invokes the unchanged planner. Its independent absolute ceiling,
arena and epoch checks retain their existing behavior. PLAN_READY can therefore
contain an original planner decision 4 (refusal); it is not itself a successful
heap change. An admitted plan still requires an actual matching backend and
the original finish protocol before the break changes.

Private shape, integrity and stale-binding errors preserve all output bytes.
The original state and request remain readonly on every path. Header magic
is written last after its remaining fields; this specifies sequential resident
stores and does not establish atomic concurrent publication or fault rollback.

## Actual native qualification path

The build compiles four complete objects twice with the unchanged disjoint
compiler, admits them with the existing 24-object Core gate, and binds all
relocations and loaded RX bytes to the source-generated objects.

| Object | Exports | External calls |
| --- | --- | --- |
| Prepare | native_disk_init_brk_prepare_v1 | Admission, then planner only when allowed |
| Admission | native_disk_init_brk_data_rlimit_admit_v1 | Original data-limit scalar |
| Planner | native_disk_init_brk_plan, native_disk_init_brk_finish | None |
| Data-limit scalar | native_linux_check_data_rlimit | None |

The composition has four objects, five exports, eight ABI records and three
external rel32 call sites. All five exports receive complete transitive stack
analysis under the existing 65,536-byte primitive policy, including the external
CALL return address. Runtime and syscall stack proofs remain separate.

The scalar's existing source has a link-scalar profile header. The build keeps
that tracked file unchanged and creates an explicitly recorded derived compile
input with the disjoint profile header. Every byte after its first line must
equal the original source. This gives the unchanged scalar instructions the
view ABI metadata required by the existing view prelink gate. The build report
records both source identities; the gate is not modified and the resulting
scalar export is included in stack and native composition checks.

The host campaign covers all complete roots and allocated padding, readonly
input mappings, exact-end protected cases, high-bit descriptor lengths,
actual NULL-pointer early shape refusals, readonly aliasing, and eight
continuations on one retained output allocation. Three separately HIA-compiled
incorrect consumers exercise refusal status leakage, incorrect old-break
selection and confusion between requested and old break.

The saved reader recomputes the value oracle from complete recorded inputs and
outputs, verifies every retained output transition and complete observed mapping,
and rechecks object/source/tool bindings. It does not load subject libraries or
execute target functions. Its optional objdump decoding is static analysis.

~~~sh
python3 -B tools/author_disk_init_brk_prepare_v1.py --check

python3 -B tests/test_disk_init_brk_prepare_v1.py \
  --model-only --output build/brk-prepare-model-v1

python3 -B tests/test_disk_init_brk_prepare_v1.py \
  --core-compiler /absolute/path/to/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/path/to/disjoint \
  --output build/brk-prepare-native-v1

python3 -B tests/test_disk_init_brk_prepare_v1.py \
  --replay-report build/brk-prepare-native-v1/report.json \
  --output build/brk-prepare-replay-v1
~~~

Use fresh output directories. The standalone Make fragment
tools/brk_prepare_v1.mk provides the corresponding entry points.

## Remaining integration

The real selected-task association, coherent task/limit lifetime, physical
allocation and zeroing, exact page-table transaction, syscall12 capture/return
and default-image composition remain required. The ordinary prepare entry
closes the missing admission-to-planner source connection. It neither passes
a fabricated backend outcome to finish nor promotes the whole-Linux acceptance
ledger.
