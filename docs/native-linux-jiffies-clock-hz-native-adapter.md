# Independent native-case adapter for supplied-HZ jiffies/clock conversions

## Scope and current state

This candidate adds an ordinary native-case adapter, sixteen pure data/ABI controls,
and complete parent source-data fixtures. It does not change the shared native
runner, static admission helper, source launcher, Makefile, or workflow.

The numerical producer and independent oracle are the exact source26 cohort
published at commit 3c7ac1990802abe9cb454a1453e825d578123b0b. Its original source
job was 1a2a4fa38d5-d253-1638e: 26 source controls, 53,892 original corpus rows,
112 literal goldens, and complete source observations were retained. That result
is source qualification only. The existing source26 suite is not repeated.

The new sixteen controls have not been executed in this preparation. Their exact
future request and protected output directory are reviewed separately. Every
count marked "planned" below is static corpus arithmetic, not host execution.
This candidate supplies no compiler, decoder, gate, library load, native call,
guest, or default runtime integration credit.

## Public ABI and stored values

| Export | Parameters | Complete output |
| --- | --- | --- |
| native_linux_jiffies_to_timespec64_hz_v1 | raw u64 value, raw u64 HZ, mutbuf | 16 bytes: seconds u64 at 0, nanoseconds u64 at 8 |
| native_linux_jiffies_to_clock_t_hz_v1 | raw u64 value, raw u64 HZ, mutbuf | 8 bytes: complete raw clock_t representation |
| native_linux_clock_t_to_jiffies_hz_v1 | raw u64 value, raw u64 HZ, mutbuf | 8 bytes: complete raw jiffies value |
| native_linux_jiffies_64_to_clock_t_hz_v1 | raw u64 value, raw u64 HZ, mutbuf | 8 bytes: complete raw clock_t representation |

Each record remains [1, 1, 7], four flattened words, result code 1, effect mask 12,
and metadata contract 1. The original object contract is four records and
32 + 320 * 4 = 1312 metadata bytes. It has no imports. All multibyte fields use
little endian order. Timespec64's entire sixteen-byte output is observed, including
both fields and the surrounding guard bytes.

The value word is never narrowed. Only HZ is normalized to its low 32 bits; the
admitted range is 12 through 12,287. The original exact-shape and HZ refusals return
raw 2**64 - 22 and leave the complete output unchanged. A high sign bit in a
successful clock_t output remains data; the separate status is zero.

The unchanged independent reference preserves the selected Linux C operation
order, unsigned wrap points, inclusive reverse-conversion threshold, and the GNU
signed-conversion implementation contract. At HZ 20 and value 2**63,
jiffies_to_clock_t retains raw 2**63, while jiffies_64_to_clock_t produces zero.
The adapter does not replace these formulas with a common ideal ratio. A
successful clock_t output of all one bits is not interpreted as an errno.

## Adapter contract and complete data closure

tests/linux_jiffies_clock_hz_native_cases.py directly uses the original cases and
reference modules. Each selected row retains all five original fields, label,
ordering, complete scalar values, and output length. It adds the existing generic
fields id, entry, args, and output_index=2. No result is precomputed in
selected_cases. Each output is independently owned and deterministically
prefilled. expected(case) calls the original expected_bytes oracle and returns a
fresh complete output copy; refused outputs remain unchanged.

The adapter derives from the complete 12,105-byte published forward adapter
646ac97304a1ff80a143f6fb3079859856252310. Eleven explicit edits restore that whole
file exactly. clone_args, expected, and _checked_pin retain complete original
function bytes. There is no new observer or loader.

All 34 author data pins are preserved with complete bytes, SHA256, Git blob and
mode checks. The original source-lock local_path set explicitly selects 29 Linux
files. The other five inputs are the complete GNU integer-conversion document,
the existing Disjoint toolchain lock, and three complete parent author/HIA/
interpreter fixtures. No optional repository field is used to classify a Linux
input. Nonmatching components return an empty set before converting or reading
the supplied root.

The frozen published generic runner is included only as a .py.txt data fixture.
Controls parse its actual COMPONENTS and relevant function bodies with ast.
They never import or execute that file, the source author, HIA interpreter, or
original source26 module. This parent has twenty components and does not register
jiffies_clock_hz. A later shared integration must first rebase against the
then-qualified shared21 parent.

The isolated candidate inventory is planned to contain 53 files: all 46 original
source-cohort files unchanged, three new adapter/control/document files, and four
complete data fixtures. The planned functional source closure is 51 files; the
two documents remain inventory-only. Preparation and actual read auditing must
measure these predictions; they are not observed execution counts yet.

## Targeted pure controls

The sixteen new methods cover the complete ABI and immutable inputs; all original
row fields and ownership; independent full-output bridging; all 112 literals at
eight synthetic offsets; shape and HZ refusals; full value words versus HZ aliases;
wrapped products and low-HZ operation order; Python carrier refusals; incomplete
oracle-output refusals; all 34 pins; pre-I/O noncomponent dispatch; altered,
missing, or wrong-mode data; canonical path and symlink refusals; AST-only parent
interface compatibility; synthetic full-allocation mutations; and the adapter
whole-file inverse.

Synthetic observations contain only bytes and explicit zero machine calls.
The parent guard construction is retained verbatim: prefix 32 + offset bytes,
suffix 32 bytes. Every byte before and after the view is compared. Negative
controls include swapped timespec fields, u32 truncation of timespec seconds or
raw clock outputs, changed prefix/output/suffix bytes, wrong arguments or view
geometry, incomplete root bytes, noninteger status, and false machine credit.
These are data-recorder controls, not subject calls.

Eight complete top-level control helpers are unchanged. Three existing data/path
methods are retained whole. The complete control old/new edits are supplied
separately for review. No historical suite is claimed to have run again.

## Future ordinary campaign and integration boundary

The original corpus has 53,892 rows, 13,473 per export: 53,712 successful model
results and 180 refusals. The component-specific alignment plan is exactly 0..7.

| Planned quantity | Count |
| --- | ---: |
| Calls over all original rows and eight offsets | 431,136 |
| Calls per export | 107,784 |
| Successful results | 429,696 |
| Refusals with complete output preservation | 1,440 |
| Full allocation bytes per before/after sweep | 33,804,624 |
| Literal-only synthetic observations in this control suite | 896 |

The allocation total is sum(32 + offset + original_output_length + 32), including
all refused output sizes and original 4,096-byte cases. It is not merely the sum
of successful payload sizes.

Later integration needs registry/corpus entries, this component's 34 data pins,
the existing four-record static ABI contract, and a component-specific eight-offset
branch. The compiler, original gate, complete text/metadata binding, load admission,
stack policy, full-u64 status observer, and saved verification remain unchanged.
No such shared edit or machine stage occurs here. Runtime dispatch and
Linux-wide completion remain open.
