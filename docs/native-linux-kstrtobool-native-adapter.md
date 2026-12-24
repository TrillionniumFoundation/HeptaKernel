# Linux kstrtobool ordinary adapter candidate

## Present state

This is an unexecuted R2 ordinary native-case adapter and pure-data control candidate.
The R1 private runner and sixteen-control candidate remain immutable unexecuted
history; R2 adds one strict JSON observer change and a direct pure-function control.
It does not add a shared component, run a compiler, load a library, call a subject,
or start a source/VM suite. The existing kstrtobool HIA remains the implementation.

The source basis is main `7c49adaafadd967a27c2764a501854e47652dd7a`.
The original source qualification is the immutable report
`f5355178e5b4fff63c5b5f00087d2bf4a13eee66` from job
`1a2a5754f36-d253-16e87`: 16 controls passed over 19 declared inputs and
five project modules. It recorded 66,052 original corpus rows, 440 literal rows,
6,610 properties, 24 semantic mutants, 18 parser refusals, and 28 observer/pin
refusals. Its VM counters remain 73,152 calls and 73,148 returns; the four
deliberate exceptional/fuel paths are not normalized away.

The old source ABI qualification label and original source document retain their
candidate-time bytes. The report above records their later source result.
This candidate does not claim that the old SOURCE16 was executed on its changed
metadata tuple. Original source tests and VM are read as data and are not imported
by the new adapter controls.

## Complete input and output contract

The public HIA export stays `native_linux_kstrtobool_v1`. Its two parameters are
a captured read-only byte view and an exclusively mutable byte view. The ordinary
flat ABI is four u64 words: input address, input length, output address, output
length. Parameter codes are `[6, 7]`, result code is `1`, effect mask is `14`,
metadata contract is `1`, and its single record occupies 352 metadata bytes.
It has no imports. Success returns raw status zero and writes exactly one byte,
either `00` or `01`. Failure returns raw u64
`18446744073709551594` and preserves the entire output root.

The payload byte is an explicit canonical encoding. It is not a host C bool
object and it does not request the native bool-result admission branch.
The unchanged ordinary u64 admission accepts the existing signature.

The complete captured input is retained. Its stable Linux definition checks the
first byte: e/E, y/Y, t/T and digit 1 select true; d/D, n/N, f/F and digit 0
select false. Only o/O selects a second-byte table: n/N selects true and f/F
selects false. Later bytes, including NUL, newline and arbitrary suffix bytes,
do not change the result. The adapter adds no token terminator, whitespace
normalization or 4,096-byte scan limit. An empty view and o/O without a second
captured byte are the explicit existing typed-view refusals. Output length must
be exactly one before classification. Raw control bytes 0x10 and 0x11 stay
invalid and cannot alias digits through case folding.

`clone_args` admits only an exact tuple/list of two exact byte carriers.
Each carrier must be bytes, bytearray or a one-dimensional contiguous unsigned
byte memoryview. It snapshots the full input to bytes and independently owns a
new output bytearray, including when the supplied carriers shared storage.
Bad HIA lengths remain cases. Python booleans, strings, numeric carriers,
subclasses and non-byte/noncontiguous views are rejected rather than coerced.

`selected_cases` preserves every original label, entry, captured byte, output
poison and family, in the original order. It adds an id, output_index 1, explicit
origin and independently cloned arguments. `expected` calls only the published
byte-table oracle. It requires an exact integer status and exact complete bytes;
success additionally requires one canonical payload byte. It does not turn
False into status zero or normalize an oracle refusal that changed output.

## Two exact metadata declarations

The current generic `locked_linux_paths` requires a top-level lock commit.
The original bool lock contains the same fixed commit under `linux.commit`
and in all eight Linux rows. All of those existing values and the ABI reference
are verified equal before proposing one same-value top-level alias.

Only these original inputs change:

- `compatibility/native-linux-kstrtobool-v1-linux-source-lock.json`: the alias.
- `tools/author_linux_kstrtobool_v1.py`: its complete lock string literal.

The other 17 of 19 original source inputs stay byte-identical. The HIA, ABI,
reference, corpus, typed interpreter and original 16 control methods do not
change. Every author function and all ten author data pins stay identical.
Both complete original metadata files remain fixtures. The two complete
forward/inverse edits restore the exact source-qualified parents. There is no
fallback to an unchecked commit and no change to the generic discovery helper.

## Independent pure-data controls

Seventeen adapter controls are proposed. Their parent is the already executed
unsigned adapter/control pair `260e81750ec351e195ef44fe93aa4e989681fb17` /
`f6df73f77c0b5dabd8e291a8562d8edcdc39b21e`. That historical qualification
does not qualify this new candidate. The adapter has eight explicit whole-file
edits; its complete `_checked_pin` helper is unchanged. The R1 controls have 22
complete edits; R2 adds six further explicit changes. All 28 edits reverse to the
complete executed unsigned parent. Fifteen of the R1 method bodies remain identical;
one private-proposal method is extended and a seventeenth method is added. Ten
whole top-level data/integrity helpers remain unchanged.

The tests cover complete ABI/source identities, all original fields and order,
independent model results, output ownership, exact Python types, all 55 literal
facts, the first/second-byte tables, ignored suffixes, bad output lengths,
canonical payload admission, source qualification lineage, all ten author pins,
strict pin refusals, the private-runner inverse, and complete synthetic records.
The original source16 and unsigned adapter16 are not rerun.

The synthetic observer requires an exact list containing exactly two root
dictionaries in order. Empty mappings and strings, same-length tuples and
mappings, bool-as-int fields, missing/reordered roots, corrupt before/after
bytes, truncated suffixes, noncanonical expected payloads and changed refusals
are rejected. Four container witnesses supplement the retained root/type
witnesses. Their recorded Python container type distinguishes a tuple from the
JSON array used to serialize that refusal.

The additional control parses the complete pinned private runner as AST and
extracts exactly `guard`, `encoded_arguments`, and `validate_observation`.
It compiles those three pure functions with restricted builtins and an explicit
AST call-name boundary. It does not import or execute the runner module body.
The code filename identifies the control that performs this extraction; every
raw JSON record binds the full original private-source identity. No HIA VM,
compiler, loader, address dereference, process, or native call is involved.

Eight buffer examples over eight offsets provide 64 actual-JSON baselines and
24 JSON mutations each. The mutations include `false`/`true` and `0.0`/`1.0`
indices, non-array roots, non-dictionary rows, incomplete/extra fields, wrong
hex types/content, and wrong address types. The old pinned pure observer is
also invoked on the 128 bool-index examples to demonstrate its Python equality
alias; the R2 observer must reject them with AssertionError. A valid scalar
empty-array record stays accepted, while two old empty mapping/string aliases
are rejected. Those pure-function witnesses are distinct from VM or native
qualification, and all 1,603 raw JSON strings remain original observations.

Planned observations are 528,416 corpus/offset rows, 440 literal/offset rows,
32 synthetic record refusals, and 1,603 direct private-observer JSON records.
The last stream contains 65 accepted baselines and 1,538 refused records. These
are plans until a separately reviewed pure-data request runs. The corpus has 3,778 successes and 62,274 EINVAL cases
per offset; zero and one payloads each occur 1,889 times. Across eight offsets
the future ordinary campaign would contain 30,224 successes and 498,192
refusals, with 1,056,832 ordered begin/return journal events. For each case,
the two complete root spans across all offsets total
`1080 + 8 * (input_length + output_length)` bytes. The complete corpus plan is
74,093,008 root/guard bytes, or 148,186,016 bytes for both before and after.
No actual native calls are claimed by these counts.

The proposed isolated source tree contains 33 files: the original 19 inputs
with the two explicit metadata replacements, three new adapter/control/guide
files and eleven immutable fixtures. There are seven .py files; only the new
control module, adapter, original cases and original reference may be imported
by the proposed data suite. The eventual preparation must measure its physical,
functional and loaded-module sets rather than borrow these planned counts.
The original source document is read for the 17-file lineage check; the new
guide is snapshot data. No preparation or data-test request is issued here.

## Private ordinary-runner proposal

The full current shared23 runner is the immutable parent
`5b3cfed0879095ee570e2cafd629322562af6d92`. A private text fixture adds only
four registration details: a kstrtobool component entry, both case/reference
routes to this adapter, its component-local ten-pin source closure, and eight
offsets for this component. A fifth edit adds strict JSON checks to the existing
`validate_observation` data function: roots must be an exact list; every row an
exact complete dictionary; every root index an exact int; and both hex fields
exact strings. The original complete-byte, guard, address, range, and disjointness
assertions remain intact. All 23 existing registry entries and routes remain.
The other 35 top-level functions and the complete GuardedRoot class remain
byte-identical, including every compiler, gate, stack, loader, call and replay
function. The R1 four-edit private text is reconstructed by the explicit narrow
inverse and remains separately identified as unexecuted.
The ordinary static helper remains
`8ee2dcae191015a71a8301a4559e853da09a16a6`.

The eight Linux data files overlap the generic lock closure. The other two
author pins are the original Disjoint profile lock and complete typed-parent
fixture. The set deduplicates paths but still checks every complete pin.
This is a private proposal, not a shared registration or a native qualification.
A later machine plan must independently measure its whole source/tool closure,
retain the original ordinary gate, complete text/ABI and stack checks, and bind
its unique actual build/host/saved evidence. No kernel, guest, default runtime,
from-user conversion, ownership or privileged path is changed.
