# Native qualification boundary for frozen glob_match

This additive harness qualifies the existing `native_linux_glob_match_v1`
component and its previously prepared original-C comparison fixture. It does
not edit the HIA source, author, ABI, Linux source locks, C wrapper, headers,
shims or earlier source-only observations. Actual execution results belong in
a separate validation receipt; this document specifies the procedure and scope.

## Original tools and complete original C

The locked ordinary disjoint-profile HIA compiler builds the complete correct
module and its three declared incorrect variants. Each object is compiled
twice with identical bytes, admitted by the original native prelink gate,
linked without external subject imports and checked by the unchanged complete
ELF/stack decoder. All four exported stack graphs must satisfy the original
65,536-byte policy. No compiler replacement or stack-budget change is included.

The reference builder uses the frozen `check_linux_glob_v1_host_reference.py`
contract. Its 29 staged files include the complete unchanged pinned Linux
`lib/glob.c`, original headers and exact type/annotation/module macro regions,
the bounded environment shims and the unchanged observation wrapper. Two
compiler outputs must be byte-identical. Both actual dependency files must
equal the exact 29-file staged set. Only the wrapper and its observation getter
may be dynamically exported; imports and `DT_NEEDED` dependencies are refused.
Source bytes and modes, compiler/toolchain identities, controlled environment,
commands, dependency records, complete ELFs and provenance are retained.

The C wrapper returns the actual original bool after its bounded admission
walk. It never manufactures the match result, supplies a missing terminator or
copies/repairs the caller roots. Its getter exposes the actual private entry
counter: zero for a metadata/required-byte refusal, one for an original call,
including a successful original no-match result of zero. Each native case calls
the wrapper and then its getter. The campaign reports HIA entries, wrapper
entries, getter entries and actual original `glob_match` entries separately.
The hidden original `glob_match_len` remains compiled as part of the complete
translation unit but is not called or implemented by this HIA component.

## Native memory boundary

Each call retains both complete independently allocated readonly roots,
enclosing canaries, independent logical offsets/lengths, actual pointer words,
return values and paired attempt/return events. The HIA and reference roots
are separate physical allocations with the same complete input bytes.
The unchanged contract qualifies disjoint roots only; readonly aliases are
not added by this batch.

The generic sealed loader, allocation transport and replay audit are reused
from the qualified UCS-2 batch without changes and are pinned by whole-file
identities. Every library is copied to a fully sealed memfd. Before and after
each HIA, wrapper and getter call, the complete original file, sealed file and
loaded text are checked against the admitted bytes. The reference getter uses
the same retained C buffers immediately after its wrapper call.

Case coverage includes all frozen ordinary/boundary/shape cases and exact
original KUnit data, expanded unsigned-byte ranges, independent enclosing-root
geometry and logical endpoints, resident extents beyond 4,096 bytes, long
literal/class scans and latest-star retries. These use the unchanged independent
memoized language model and, where both logical strings contain a terminator,
the separate regular-expression oracle. Original kernel KUnit machinery and
ATA device consumers are not executed.

Two persistent sequences retain native allocation identities across sixteen
calls. One reproduces the original four-step source sequence; the other checks
entry-counter resets across match, no-match, required-byte and raw-shape
transitions. Only explicit recorded caller updates change backing bytes.
Logical lengths may change independently of the retained allocations.

A separate protected child places complete roots immediately before inaccessible
pages and makes their accessible mappings read-only. It tests original
required-byte boundaries, early terminal branches, class fallback, escapes,
star lookahead, high-u64 shape rejection and long resident scans. Both the HIA
and bounded C wrapper execute these cases, with the original-entry counter
checked after every wrapper call. A fault, timeout, mutation or unexpected
counter value fails qualification. These probes provide bounded architectural
memory evidence, not an observation of every native load's order or count.

## Incorrect variants and saved replay

The three declared incorrect HIA variants must reproduce their exact known
counterexamples and disagree with the correct model/original reference.
Saved replay checks the exact source/tool closure, all four builds and stack
proofs, actual C dependencies, both native parts' common build/reference binding,
complete roots, retained allocation identities, independent logical views,
every actual original-entry counter and the complete event stream. Ten modified
observation controls test results, source bytes, enclosing guards, refusal and
no-match entry counts, full-u64 metadata, logical lengths and loaded-text binding.

The saved-replay execution guard admits only the original static decoder's
exact objdump command over complete text from the four bound HIA libraries.
A successful replay requires exactly twelve static decoder attempts and zero
rejections, with a completed/inactive audit scope. Other process/library
execution is refused. The inherited loader and glob entry wrapper check the
same guard, so saved replay makes no new HIA, C-wrapper, C-getter or original
glob calls, compilations, library loads or guest executions.

## Reproduction and limits

Use fresh output directories outside the repository with the locked Core and
disjoint compilers and a Linux x86-64 LP64 Python runtime supporting memfd seals:

```text
/usr/bin/python3 -I -S -B tests/test_linux_glob_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_glob_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_glob_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow `.github/workflows/native-linux-glob-v1.yml` performs the source
checks, tool restoration, compilation, native campaign and audited replay, and
retains complete outputs on success or failure. Reports bind original absolute
artifact/tool paths. A retained archive does not establish portable restoration
without a separately executed relocation test. Default runtime adoption,
readonly alias qualification, `glob_match_len`, kernel guests and ATA consumers
remain outside this batch; full Linux acceptance remains **HOLD**.
