# GCD: two original ordinary-compiler observations

## Frozen scope

The inactive observer `tools/check_linux_gcd_objects.py.in` compiles the exact
3,669-byte `src/linux_gcd.hepta.in` twice with the retained ordinary58c compiler.
This package is source only. It contains no compiler output, solver result,
model run, native ABI observation, or live-kernel qualification.

The qualification document binds the completed independent source review
`09d9fac8977c3d72d60f1b9195a65e3cd5d05f10`. That review covers the source, ABI,
complete original C relation, mathematical proof and SMT input text. The
qualification does not assert that the 19 planned SMT checks have run.

## Original program and ABI checks

The public signature is exactly `gcd(u64,u64)->u64`, corresponding to Linux's
unsigned-long declaration under x86-64 LP64. The observer checks the frozen ABI
and literal source inventory: one function, 15 blocks, 31 typed instructions,
nine branches, five jumps, one return, no imports or source calls. It requires
two scalar machine argument words, parameter codes [1,1], result1, effect8 and
contract1.

The predicted metadata contains all 352 bytes: HIALVW01's 32-byte header and one
320-byte export record. The unchanged generic reader reconstructs and compares
the actual complete section, symbol table, string tables, section layout and
relocations from each observed object. Zero source calls and external
relocations still permit the original export wrapper's single internal CALL.
No existing graph effect allowlist is modified.

## Fixed inputs and provenance

The fixed repository catalog contains 31 files totaling 1,191,906 bytes.
It retains the entire 25-file GCD source package, the original9db frame helper,
unchanged1c ordinary-only archive restorer, original archive manifest and
historical compile receipt, and the previously reviewed95b hweight framework
with its original689a peer.

All 31 inputs have been fetched from their immutable Git blobs and completely
rehashed during preparation. The source review is a separate exact input named
by the qualification document. The original source manifest keeps its null
actual-result fields and its original zero execution counters unchanged.

The observer accepts the original restorer's full 49-file output, including all
43 original ordinary toolchain files, the original views receipt and four
custody input copies. The binary is exactly 810,457 bytes with SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The complete ordinary toolchain inventory is checked before and after the
compiler observations. No bootstrap or new producer is introduced.

## Process and evidence contract

The original9db `compiler_call` is reused without modification. Its only two
calls are `ordinary-compile-1` and `ordinary-compile-2`. Each invokes the fixed
copied original binary with the complete original HIA as stdin, an empty PATH,
LC_ALL=C and the unchanged 120-second timeout. No solver, HIA interpreter,
linker, prelinker, library, provider, guest or candidate native entry is called.

The observer requires both complete stdout objects to be equal, both original
processes to exit0, and both original stderr files to be empty. It preserves
the four streams, original commands, source/tool snapshots and object. Every
original input, saved copy, stream and object is reread before its final PASS.
This is still a future contract; no observed result is supplied here.

The expected successful directory contains 46 regular files: 31 repository
snapshots, six common snapshots, three ordinary compiler inputs, four original
streams, one object and one raw report. There are 40 preserved input snapshots
and 45 pre-report artifacts. The complete path and mode tables are in
`expected-layout.json`; every future unknown raw identity remains null.

The output root must be fresh and separate from repository/restoration roots.
Create-only writes, the existing BaseException failure closure and original
stream preservation are retained. A failed final check cannot qualify a
partially verified PASS receipt.

## Complete text derivation and binding

Five whole literal patches derive the GCD unbound template from95b. The complete
unbound source is preserved as history. One subsequent assignment replacement
binds PREREQUISITES_SHA to the exact real qualification document. Full forward
and reverse text comparisons reproduce both complete sources. Twelve common
definitions remain byte-identical to the reviewed original; all16 definitions
are identical between the GCD unbound and bound forms.

The qualification is checked before output creation, helper extraction or
compiler invocation. Identity comparisons use only bytes/SHA256/Git blob;
review-only behavioral fields are not confused with file identities. No
runtime patching or relaxed JSON parsing is added.

## Invocation after independent source review and scheduling

```text
python3 -I -S -B tools/check_linux_gcd_objects.py.in \
  --repo REPO \
  --restored RESTORED \
  --prerequisites compatibility/linux-gcd-compile-prerequisites.json \
  --output FRESH_OUTPUT
```

The command is a documented future interface, not an executed command.
Root owns integration and scheduling. Preparation ran no Python AST, candidate,
model, solver, compiler, native binary or CI and changed no ref.
