# int_pow: two original ordinary-compiler observations

## Frozen scope

The inactive observer `tools/check_linux_int_pow_objects.py.in` accepts the
exact 1,441-byte `src/linux_int_pow.hepta.in` and plans two invocations of the
retained ordinary58c compiler. This package supplies source and fixed inputs.
The original compiler, SMT solvers, native ABI fixtures and CI have not run as
part of its preparation.

The qualification binds the real independent source review
`3db45e51c6f2fade50a975e416a5b97b2ce002d5`. It covers the HIA, ABI, complete
original C relation, modular proof, SMT text and source manifest. Its conclusion
does not turn the 15 planned SMT queries into measured solver results. The
author of this observer is also the HIA author; independent review of this
observer remains a separate step.

## Public contract and complete metadata

The signature is exactly `int_pow(u64,u32)->u64`, matching the frozen Linux
declaration under x86-64 LP64. The complete input domain is every unsigned64
base and every unsigned32 exponent. The source proof establishes the result
base^exponent modulo2^64, including exponent0 returning1. The original final
unused square is retained in the HIA text.

The observer requires one function, six blocks, eleven typed instructions,
two branches, three jumps and one return, with no imports, source calls, unit
instructions or memory operations. There are two scalar argument words:
parameter codes [1,3], result code1, trap effect8 and contract1. The checked
right shift retains its unsigned32 operand and fixed count1; both
multiplications remain the original supported wrap operation.

The predicted metadata contains all 352 bytes: the HIALVW01 32-byte header and
one 320-byte record. Its complete predicted identity is
`562c397079ee019c05102bf14b0771619986eb15`. The unchanged original generic
reader reconstructs the complete ELF layout, sections, symbol/string tables
and relocations, and checks the full metadata section. Zero source calls and
external relocations still permit the original export wrapper's one internal
CALL. No graph effect allowlist or compiler profile is widened.

## Complete original inputs

The fixed repository catalog contains 33 files totaling 1,155,214 bytes. It
retains all 27 files of the original int_pow source package, including its
manifest, plus the original9db frame helper, unchanged1c ordinary-only
restorer, original archive manifest and historical compile receipt, reviewed95b
hweight observer framework and its original689a peer.

All 33 files were fetched by immutable Git blob and completely rehashed during
source preparation. The real3db source review is separately identified by the
qualification and is checked before output creation or helper extraction.
Identity comparison projects exactly bytes, SHA256 and Git blob; review
behavioral fields are not mistaken for file identities.

The unmodified restorer produces 49 original files: all43 ordinary toolchain
files, the original views receipt, four custody input copies and its receipt.
Every original file remains data in that restoration tree. The compiler copy
made by the observer alone receives mode0500. Its exact original identity is
810,457 bytes, Git `56a78bd57f33313b8ecbec3a87cf10794940956f`, SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The complete43-file inventory is checked both before and after the compiler
observations. This observer introduces no bootstrap or new producer.

## Process and custody contract

The unchanged9db `compiler_call` is called at exactly the two fixed labels
`ordinary-compile-1` and `ordinary-compile-2`. Each receives the entire
frozen HIA as stdin, invokes the exact copied original binary with empty PATH
and LC_ALL=C, and retains the original120-second timeout. No HIA interpreter,
SMT solver, linker, prelinker, native subject, provider, guest or library
loader is called.

A future successful receipt requires two exit0 results, empty original
stderr files and identical complete stdout objects. Both original outputs,
all four streams, commands, original inputs and saved copies are retained.
Every original input, all43 toolchain files, every saved copy and both
original streams are reread before final qualification.

The complete expected output is 48 regular files:33 repository snapshots,
six common snapshots, three ordinary inputs, four streams, one object and
one raw observer report. There are42 saved input copies and47 pre-report
artifacts. Counting the independent source review and full49-file restoration
tree gives86 unique original input paths. `expected-layout.json` lists every
path, mode and available identity; future result identities remain null.

Output must be fresh and separate from repository/restoration roots.
Create-only writes and the inherited BaseException failure closure remain
unchanged. Unverified PASS receipts are removed on failure while original
streams and a failure inventory are preserved when possible.

## Whole-text derivation

Five complete literal patches derive the unbound int_pow observer from the
reviewed95b framework. The full unbound source is preserved as history
`17a19b4d1df5f6217f144ee9513bf5073c3ef7d2`, together with its original pending
qualification template. A single PREREQUISITES_SHA assignment then binds the
actual qualification document. Complete forward and reverse comparisons
recover both entire sources. Twelve generic definitions remain byte-identical
to95b; all16 definitions are identical between the unbound and bound int_pow
forms. No source patch occurs at runtime.

The fixed catalog's pending-review wording describes the preserved unbound
stage. The separate actual qualification supplies the completed independent
source review without changing that historical catalog. Original source,
proof, manifest, toolchain locks and limits remain unchanged.

## Future invocation

```text
python3 -I -S -B tools/check_linux_int_pow_objects.py.in \
  --repo REPO \
  --restored RESTORED \
  --prerequisites compatibility/linux-int-pow-compile-prerequisites.json \
  --output FRESH_OUTPUT
```

This is a documented interface, not an executed command. Integration and
scheduling belong to root. No Python AST, candidate, HIA model, solver,
compiler, native executable or CI ran during this preparation; no ref changed.
