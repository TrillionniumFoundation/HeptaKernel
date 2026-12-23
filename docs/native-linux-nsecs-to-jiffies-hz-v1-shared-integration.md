# Supplied-HZ nanoseconds to jiffies: shared native integration

The `nsecs_to_jiffies_hz` component routes the existing
`linux_nsecs_to_jiffies_hz_v1` HIA source through the shared ordinary time64
object builder, guarded host runner and execution-free saved replay.

## Value and ABI contract

Both `native_linux_nsecs_to_jiffies64_hz_v1` and
`native_linux_nsecs_to_jiffies_hz_v1` take raw u64 nanoseconds, raw u64 HZ and
one mutable eight-byte output. Their parameter codes are `[1,1,7]`, with four
flattened words, u64 result, effects 12 and contract 1. One object contains two
exported records, no imports and an expected 672-byte metadata section.

Success returns zero and writes a complete little-endian u64. Refusal returns
the full u64 representation of `-EINVAL` and preserves the complete output.
The reference normalizes only HZ through its low 32 bits, admitting 12 through
12,287. The existing HIA keeps Linux branch priority, unsigned multiplication
wrap before division, the 512 branch, rounded generic denominator and LP64
alias behavior. Kernel callers must supply their actual configured HZ.

## Source and workflow integration

The native registry selects `linux_nsecs_to_jiffies_hz_native_cases` for both
case and expected-value routes. It preserves every original dataclass field
and delegates numerical behavior to the unchanged reference's
`expected_bytes`; the raw reference is not itself a case-shaped
`expected(case)` adapter.

The component-specific source branch checks all 17 author pins, including 15
Linux source-lock members. Existing ABI `linux_reference` and lock-row
`local_path` aliases preserve all earlier fields and canonical author output.

The isolated source launcher stages 27 functional inputs. The earlier source21
campaign had 28 physical files, of which the draft documentation was not a
functional read. Its current ABI, source-lock and author identities come from
`19b550485241f2966ebacbd75d9573d58379bf5e`; the original 21 test methods, HIA,
case generator, reference and typed interpreter retain their original bytes.

The evidence collector retains the six original corpus, literal, property,
divider, semantic-mutation and parser-refusal lists without replaying them.
Interpreter attempts and returns remain distinct: the earlier source result
recorded 15,698 attempts, 15,695 returns and three bounded refusals.

The Make source target is `test-linux-time64-nsecs_to_jiffies_hz-source`.
The automatic CI matrix includes the new component. Symmetric push and
pull-request paths cover HIA, ABI/lock, tests, tools, documentation, pinned Linux
references and both fixture directories. Existing tool restoration, object
admission, stack policy, host execution and saved replay commands are retained.

## Direct integration checks

Twelve controls cover complete parent reconstruction, registry/alignment
isolation, both ABI records, all 17 author pins, complete synthetic observations,
full-width scalar words, complete output/guard refusals, unchanged machine
functions, lossless evidence collection, exact input staging and drift refusal,
Make/workflow coverage and complete original case mapping.

Earlier shared methods remain bound to complete parent files; current controls
also exercise the new component directly. The accepted adapter16 result is
retained as provenance. The static admission helper and machine-bearing
functions keep their preceding bytes.

## Native acceptance target

The 14,828 original cases comprise 13,552 primary and 1,276 alias rows.
Every case has a mutable output view. Eight offsets require:

| Quantity | Target |
| --- | ---: |
| Public calls | 118,624 |
| Primary / alias calls | 108,416 / 10,208 |
| Successful / refused calls | 117,984 / 640 |
| Begin and return journal records | 237,248 |
| Complete allocation and guard bytes compared | 8,960,048 |

These are acceptance targets. Synthetic source observations and actual native
calls retain separate reports and process identities. Native qualification
requires object/linked-text checks, measured stack demand within the unchanged
65,536-byte policy, complete guarded calls and independent saved replay.
Results must bind the exact candidate commit and original CI or host job.

Hardware time acquisition, scheduling, timer delivery and public syscall
integration remain subsequent whole-system work.
