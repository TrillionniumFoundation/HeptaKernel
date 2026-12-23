# Ktime delta corpus adapter

This source-only adapter prepares the already published `ktime_us_delta` and
`ktime_ms_delta` corpus for the ordinary scalar observer. It changes no HIA,
ABI, author, mathematical reference, original corpus, or text interpreter.
The frozen leaf source and its 26 source/model controls remain the separate
checkpoint `19fdd1745fa65fb11e4a44d5d76f3482ae637bcf`.

## Exact corpus mapping

The generic observer read for this design is
`tests/linux_time64_native.py`, Git
`e9b93837507a9148ea997d0650f381d3b3e91ab9`, at repository checkpoint
`7d9d67f442e20206b3ea27f73f6c231ee764ff47`. Its actual field is named
`entry`, not `export`. The published order adapter
`ec9392b16198d449728a542f83394af7095eb19d` uses the same field.

| Frozen source row | Adapter row |
| --- | --- |
| `id` | The identical `id`, in the same position |
| `category` | The identical classification label |
| `entry` | The identical public export name in `entry` |
| `arguments`, a two-element list | An immutable two-element `args` tuple, with both raw words unchanged and in later/earlier order |
| No output root | `output_index = None` |
| `expected` | Checked against the independent reference; not used as the observer's result oracle |

`expected(case)` directly calls
`linux_ktime_delta_v1_reference.expected(entry, later, earlier)` and returns
the full raw-u64 result together with the unchanged argument tuple. It does not
invoke the HIA interpreter, use a cached expected field, narrow either input,
mask the returned word, convert a negative quotient to an errno, or normalize
the result through a Boolean type.

All 3,314 original rows are retained: 40 explicit boundary rows, 1,458 signed
anchor-product rows, 512 bit-position rows, 792 translated division-cut rows,
and 512 deterministic full-word rows. Each of the two exports has 1,657 rows.
The source labels intentionally preserve some repeated export/argument vectors.
The adapter rejects duplicate case identities, but does not deduplicate these
repeated stimuli or copy the order adapter's stronger vector-uniqueness rule.

The underlying semantics remain subtraction with the fixed Linux target's
signed-wrap contract before division toward zero. Raw results encoding negative
quotients are ordinary data. At a raw difference of 2^63 both argument orders
have the signed-minimum difference; the adapter adds no antisymmetry assumption.

## Compatibility already present in the frozen ABI

The existing delta ABI already has the exact fields consumed by the current
`component()` and `locked_linux_paths()` functions:

- `profile = hepta.hia.program.disjoint.v1`;
- the exact HIA source path and complete source identity;
- exports in microsecond-then-millisecond order;
- parameter codes `[1, 1]`, result code `1`, result name `u64`, effect mask
  `8`, scalar register words `2`, and metadata contract `1`;
- no imports, with both import count and export count explicit;
- `linux_reference.commit` and `linux_reference.lock`;
- all 12 complete Linux lock rows with `local_path`, byte length, and SHA256.

The deterministic author's literal ABI template already produces these export
and Linux-reference fields. Neither the ABI nor the author needs a schema or
semantic edit for this adapter. The original author's 28-file source-control
closure remains frozen; this adapter has its own controls and evidence.

The current `linux_time64_native_static.py` source, Git
`f35fbd365b74aee64bee537506972db2cf6636d0`, admits this ordinary raw-u64 record
shape through its existing non-bool branch. Its special fixed-jiffies bool
branch is not involved. This is a source-level compatibility conclusion, not
proof that a new object, linked image, gate, or stack has passed.

## Later shared integration plan

No shared registry or native module is changed by this source increment.
After the separately owned shared revisions are settled, a minimal reviewed
integration can add one component mapping from `ktime_delta` to
`linux_ktime_delta_v1` and one corpus mapping using
`linux_ktime_delta_native_cases` for both the observer's cases and reference
interfaces. The adapter exposes `EXPORTS`, `selected_cases()`,
`expected(case)`, and `corpus_summary()`.

The actual native `source_paths()` follows Python imports, includes the author,
and checks the Linux lock. Import traversal alone does not discover data
paths stored as literals in `author.PINS`. The existing ktime-units-specific
data reader is gated to the `ktime` component and must not silently stand in
for delta. A later shared increment must explicitly bind the following six
complete non-Linux author inputs, deduplicating any overlap with the ordinary
compiler closure:

| Exact author data path | Git blob |
| --- | --- |
| `tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt` | `5a509c2592420c6fcb869be2dc41da2e1630a419` |
| `tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt` | `d831a704c6e21eb9d2bcf145d18a229c53916b5d` |
| `compatibility/hia-link-disjoint-toolchain-lock.json` | `a4b8a2a59ba99c11187cd93c8b0ca402088cd28f` |
| `src/linux_ktime_units_v1.hepta` | `6596b3f8b21e83a563569c7aa0aee4a995cccbdd` |
| `compatibility/native-linux-ktime-units-v1-abi.json` | `cb580b9b44493a3af2bf58a7c5441c7169070ab3` |
| `tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt` | `2ad646632fb785ad0b105103596a2380d41f731d` |

The 12 upstream Linux files are separately discovered through the existing
lock reader. The three `.py.txt` files remain data: no import or execution is
needed. Complete bytes, SHA256, Git identity, and modes should be bound by the
new data reader. The native source set must then be measured on the actual
shared candidate and checked against real reads; this document does not assign
an unmeasured final native-closure count.

A later ordinary build would retain the original qualified compiler, original
cap24 gate, static object/text/link checks, and complete-export stack policy.
The declared subject is one closed object, two ABI records, zero relocations,
two exports, and 672 ABI-section bytes. Its source has six functions, not a
reason to change a compiler capacity. Two identical subject compilations and
the original gate compilation/admission would require their own execution
authorization and evidence. The stack policy remains
`3 * (complete_body_bound + 8) + 4096 <= 65536`.

The present generic scalar observer selects alignment `(0,)` for an all-u64
signature, so a later complete native corpus would contain 3,314 subject calls.
The existing FFI's full `c_uint64` return is appropriate; no output buffer,
four-root adaptation, bool branch, errno conversion, or signed Python FFI is
needed. A saved-data replay must retain zero new subject calls and zero loads.
These are interface expectations only; no native call is claimed here.

## Proposed bounded source checks

Twelve new controls inspect the complete row mapping, full-width literal
results and JSON round trips, preserved repeated stimuli, exact labels,
independent expected dispatch, invalid scalar/output shapes, corrupted
original goldens, missing or duplicate identities, fresh-row nonmutation,
existing ABI/lock compatibility, and the pure import boundary.

The reviewed audit request uses `python3 -I -S -B` in a new private root and
a fresh output outside that root. It binds all 28 unchanged leaf inputs plus
the three new adapter/control/document files before and after, retains a
complete snapshot, and records all actual source reads and loaded project
modules. Three complete current integration files are retained separately as
read-only review data. Their AST and relevant complete functions may be
inspected; the generic native module and static helper are not imported or
executed by this audit.

A full JSONL of the 3,314 source-to-adapter mappings and reference results is
kept as pure model evidence. The audit records its actual 12-control outcome
and complete streams, and denies subprocesses, ctypes/native loads, socket
access, and project mutations. The original 26 source/interpreter controls
are not rerun. New compiler, decoder, gate, native load/call, guest, privileged,
syscall, and runtime-adoption counts remain zero.

At the time this candidate was prepared, these twelve new controls had not
been executed. A source-preparation or AST result must not be reported as a
control PASS.
