# Deterministic UUID/GUID parsing in ordinary owned buffers

This component implements the pinned Linux uuid_is_valid, uuid_parse and
guid_parse semantics for a declared bounded caller profile. Its current
qualification stage is **SOURCE_ONLY**. The source author and typed
control-flow checks do not compile or execute HIA machine code. Machine
stack measurement, original C differential calls, protected-memory calls
and public saved-native replay remain separate qualification work.

The fixed Linux revision is
gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
The complete original files remain unchanged under
tests/linux_reference/uuid_guid_v1_locked/. The source lock binds every
original by size, Git blob and SHA-256. It retains the complete UUID source,
UUID header, hexadecimal and character classification definitions, original
KUnit file, and the actual EFI variable filesystem consumer.

## Actual source qualification

The original author run and one actual typed-source campaign both completed
successfully. The full source campaign uses the separately authored
tests/linux_uuid_guid_v1_cases.py: complete-prefix byte regex plus grouped
integer conversion, not the HIA byte loop or its packed index constants.

| Recorded source-only observation | Actual count |
| --- | ---: |
| Public validator interpretations | 9,815 |
| UUID parser interpretations | 2,068 |
| GUID parser interpretations | 2,068 |
| Ordinary source interpretations | 13,951 |
| Incorrect-source witness interpretations | 3 |
| Total public-entry source interpretations | 13,954 |
| Complete author templates checked | 4 |
| Malformed-source refusals | 23 |
| Additional direct typed-parser refusals within those controls | 13 |
| Compiler, target-library, original-C and guest calls | 0 |

The source journal retains every case's complete input and initial output,
the independent expected result, the actual interpreted return and complete
postimages, every input load with its byte value, every output store with
its previous and new byte, and every checked shift. It retains ordinary
observations separately from the three deliberately incorrect programs.

The campaign observed a maximum of 2,881 interpreted HIA statements,
four active source call frames, 68 input loads and 16 output stores.
These are source-interpreter observations. They do not measure machine
instructions, native stack usage, resident host guards or execution of
original Linux C.

The ordinary observations include all byte classes at every validator
position, parser byte-class and edge combinations, invalid syntax with
unchanged outputs, short actual views, ignored suffixes, unconstrained
version/variant bits, the pinned original parser examples, and complete
output-layout checks. The model's separate logical upper-length checks are
not counted as allocations or HIA calls on huge resident buffers.

The three interpreted incorrect templates exhibited their declared wrong
results: accepting a bad separator, omitting the GUID byte permutation,
and altering output before returning a syntax error. Their results differ
from the independent correct model. None was compiled or loaded.

Actual process identities:

- Author generation/check: 1a2c280dd09-49c7-17bcb, exit 0, complete stdout and stderr.
- Source interpretation: 1a2c2936438-49c7-17e1b, exit 0, complete 243-byte stdout and zero-byte stderr.

The source report is 33,533 bytes, SHA-256
2c0dd321750a27e09771e7cfd0c8bee5208123f8bb42083ffaf378f48e8d3060.
The complete compressed journal is 473,524 bytes, SHA-256
983426d6c66e1015d408fb864a26ef8eded5c1f5da930c1ffadb0ce7caf8b950.
The report binds 16 unchanged input files and all four exact interpreted
HIA templates. Original reports, journals and process acquisition remain
separate evidence files; they are not rewritten into a native result.

The public pure-source entry is:

    python3 -I -S -B tests/linux_uuid_guid_v1_source_eval.py \
      --output /fresh/output/uuid-guid-source-eval

It refuses an existing output directory and prohibits target library,
compiler, child-process and network execution during interpretation.
Future native qualification must separately retain actual compiler/linker
streams, loaded text, complete ordinary and protected-memory observations,
the unchanged original C comparisons, meaningful compiled incorrect
variants, and a saved-only reader under the existing 65,536-byte stack policy.

## Public interfaces

| Export | Parameters | Physical argument words | Effects | Result |
| --- | --- | ---: | ---: | --- |
| native_linux_uuid_is_valid_v1 | stable readbuf | 2 | 10: read + trap | 1 valid, 0 invalid or refused shape |
| native_linux_uuid_parse_v1 | stable readbuf, exclusive mutbuf | 4 | 14: read + write + trap | 0, -EINVAL, or separate HIA_BAD_SHAPE |
| native_linux_guid_parse_v1 | stable readbuf, exclusive mutbuf | 4 | 14: read + write + trap | 0, -EINVAL, or separate HIA_BAD_SHAPE |

All returns are unsigned 64 words. Parsing syntax failure is
18446744073709551594 (-22 modulo 2^64); adapter shape refusal is
18446744073709551360 (-256 modulo 2^64). The validator intentionally returns 0
for both syntax failure and refused shape. A later reference wrapper must
determine actual original algorithm entry from admission, rather than
deducing it from this overlapping return value.

The captured input must have an actual, resident length from 36 through
INT64_MAX. A parsing output must have an actual, resident length from 16
through INT64_MAX. The roots are physically disjoint; the output is
exclusively mutable; the input stays stable for the entire validation and
conversion. These are caller preconditions. The HIA buffer types do not
establish a live user-pointer or concurrent ownership protocol.

Every shape check precedes data loads and stores. Validation shape refusal
returns 0. Parsing shape refusal returns the separate adapter error and
leaves the complete output unchanged. No test may treat an enormous
claimed view with only a tiny resident allocation as an accepted owned view.

## The 36-byte format and short C strings

The original loop examines at most offsets 0..35. The characters at 8,13,18,23
must be hyphens; every other position must be an ASCII hexadecimal digit.
Uppercase, lowercase and mixed case are accepted. No UUID version or
variant bit is imposed by these parsing functions.

There is **no NUL requirement at offset 36**, and that offset is never loaded.
An input of exactly 36 accessible bytes can succeed without any terminator.
All suffix bytes at offsets 36 and later are ignored and unchanged, whether
they contain a NUL, another UUID, a newline or arbitrary bytes. A NUL inside
the required prefix fails the ordinary syntax check.

The original C function has no length argument and returns on its first
mismatch. It can safely reject a short NUL-terminated string when the
terminator is the first rejecting byte. A short allocation containing only
an otherwise valid prefix cannot safely be passed to the original loop,
because the next byte might not exist. This adapter conservatively refuses
every input root shorter than 36; it does not claim that original C cannot
handle any shorter string.

That distinction matters for the third invalid string in the original
lib/tests/uuid_kunit.c array. Retaining its literal short allocation is an
adapter shape case. A separately labeled allocation padded through 36 bytes
while preserving the original NUL is an admitted original-C syntax-failure
case. Their allocation shapes and results must not be silently conflated.
The original KUnit file is retained whole. Its tests have not been run by
this source author.

## Output order and failure preservation

The original private __uuid_parse validates the complete prefix before its
first store. The HIA composition preserves this order. A syntax failure
leaves every output byte, including any suffix, unchanged. A successful
parse writes exactly 16 bytes and leaves all later output bytes unchanged.

For a valid input

    00112233-4455-6677-8899-aabbccddeeff

the UUID output prefix is

    00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff

and the GUID output prefix is

    33 22 11 00 55 44 77 66 88 99 aa bb cc dd ee ff

The GUID permutation reverses the first 4, next 2 and next 2 bytes; the last 8
remain in order. It is a complete permutation and is its own inverse.
The HIA stores follow the original source pair order, targeting the selected
destination index. This is ordinary sequential semantics; the 16 individual
stores are not claimed to be one atomic operation.

## HIA composition and finite bounds

The complete source has five functions:

1. The public validator checks shape and walks the 36-byte prefix.
2. The UUID public wrapper selects text-order output.
3. The GUID public wrapper selects the original GUID permutation.
4. A common private parser performs shape, validation and conversion.
5. A private scalar hexadecimal helper classifies individual characters.

The scalar helper is the complete existing native_linux_hex_to_bin_v1
function from the separately pinned src/linux_hex_v1.hepta, with only its
declaration name changed to uuid_guid_v1_hex. Its complete donor file is
retained and identity-checked. The author checks this exact body
relationship. This new composition has no external provider imports, and
prior donor evidence does not by itself qualify the new composition.

The longest source call chain is public parse → common parse → public
validate → private hexadecimal helper: **four active frames**. A successful
validation loads 36 input bytes. A successful parse performs those 36 loads
and then 32 conversion loads, for 68 input loads total. All input indices are
at most 35. The successful parser performs16 stores, with every destination
index in0..15. Shape refusal performs zero data loads and stores.

The 16 source pair offsets and GUID destination offsets are encoded as four
little-endian packed u64 constants. The author independently recomputes
these constants from explicit original index arrays. The lane shift
(index & 7) * 8 is always one of 0,8,...56. The high hexadecimal nibble is at
most 15 and shifts left by 4. Validation and conversion loops are bounded by 36
and 16 respectively. No terminator scan or suffix traversal exists.

The source checker counts executable statements as assignments plus stores
plus terminators. It checks at most 16 statements per block, at most 16
physical block-parameter words, complete typed branch/call signatures, and
nonrecursive call depth. These source bounds are not a machine-code stack
measurement. Future compilation must retain the existing 65,536-byte stack
policy and reconstruct the actual linked path.

## Strict author and incorrect templates

tools/author_linux_uuid_guid_v1.py contains the entire correct source
template and three precisely declared incorrect templates. Validation first
binds every source byte to one of those four complete templates. It then
checks the complete typed CFG: all definitions, operand types, function and
block signatures, destinations, effects, returns, reachable blocks and
internal calls. Block parameters and SSA assignments share one
function-wide uniqueness set.

This order prevents an unexamined branch or extra instruction from bypassing
an admission check. The parser is a checker for this restricted source
family, not a general unrestricted HIA verifier. Every unknown mutation is
rejected even if it is otherwise well-typed.

The three intentional incorrect implementations are:

| Variant | Deliberate change | Distinguishing observation |
| --- | --- | --- |
| drop-hyphen-validation | Makes the separator check always true | An invalid separator can be admitted |
| guid-no-swap | Uses the text-order index for GUID stores | A non-symmetric GUID has incorrect byte order |
| write-before-validation | Writes output byte 0 before calling the full validator | An admitted syntax error changes the output |

These variants are separately named and are not correct production source.
The author check records their structural identities, but does not claim
they were compiled, loaded or called.

Malformed-source controls additionally change shape branches, prefix limits,
index tables, error codes, effects, definitions, branch argument types and
targets. Controls that are structurally malformed must fail the typed
parser as well as complete-template binding. Every complete generated
source and canonical ABI/source-lock byte is compared by --check.

    python3 -I -S -B tools/author_linux_uuid_guid_v1.py --check \
      --report /fresh/output/uuid-guid-author-check.json

--write exclusively creates the three derived files and refuses existing
paths. It is intended for a fresh source-generation directory. Neither mode
starts a compiler, loads a target library or executes original C.

## Actual later consumer and scope

The pinned fs/efivarfs/inode.c calls uuid_is_valid from efivarfs_valid_name
and guid_parse from efivarfs_create. Those are concrete future consumers
of this deterministic parser. This component does not implement or execute
either filesystem function.

The retained upstream file also contains UUID/GUID generation functions.
None is exported or called by this HIA module. Random generation, EFI access,
guest execution, syscalls, physical memory, live user copying and default
runtime adoption are outside this component's work. Full Linux acceptance
remains HOLD.

## Workspace and evidence interpretation

The working directory is an explicitly labeled independent fixed-input
snapshot without .git, built from 50 byte-verified public HeptaKernel files
at fixed commit e9b680f0c96466f6cf9bde09fb5b20ea61105da3.
The four complete source subtrees are retained and reconstructed to their
Git tree identities. The scalar hexadecimal donor is separately pinned at
dde81f22bb9c10720e69dcb4d22ce198226e72f2.
No unverified untracked file was copied and no clone was retried.

workspace-r1.json records all 50 baseline files, eight complete Linux
originals and the donor. upstream-get-acquisition-r1.json retains actual
GET requests/responses and the applicable-instruction read. Source author
reports retain exact identities and actual structural-control outcomes.
The completed source interpreter retains its actual results separately.
Any future original-C/native campaign must retain its own actual results. A source-only result is not promoted to
native qualification, guest execution or default-runtime adoption.
