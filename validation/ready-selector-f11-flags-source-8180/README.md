# Complete f11 CF/ZF origins: source stage

This packet is **SOURCE_ONLY_NOT_RUN**. It contains a new pure V8 saved-data
checker, a Node observer, fixed inputs and a prospective first-observation
recipe. Neither new file has been invoked or syntax-checked in this stage.
No old flags method, decoder, HIA source, compiled object, compiler or guest
has been run.

## Fixed input and intended property

The input is the complete f11 report
`8b58ec397e5e4be45fb1469dbef28a812cda8928`: 334 saved instruction
records over [18083,20002), 1,919 bytes, and 344 CFG edges. Its original
`2198e4` exit-zero record `57153152d32e6a99458e7fcafa4c3374e9b594d4`,
all 1,272 stdout bytes, empty stderr, frozen launch
`7b8b657939fd55a530e25f804f5013dd1cfdd96c`, and complete c7ef decoder
source are fixed separately. The old source is a data input, never imported.

The six original inputs total **1,200,747 bytes**. Adding the two new frozen
sources gives **eight files and 1,250,071 bytes**. Complete byte, SHA-256 and
Git identities appear in [the recipe](expected-recipe.json) and are checked
again before and after any future new observation.

The intended property is limited: every reachable CF/ZF read has only defined
origins under the stated conservative normal-flow model. It establishes no
flag value, branch feasibility, HIA value equivalence, actual atomic or fence
effect, memory mapping, return validity or complete caller/kernel result.
The fixed original inventory has 23 consumer sites and 25 CF/ZF reads; those
are admission counts, not a new must-defined PASS.

## Algorithm and retained uncertainty

[check-f11-flags.mjs](check-f11-flags.mjs) has no imports or I/O. Its public
analysis entry is `checkF11FlagOrigins(rawInputs)`. It validates the six
whole input hashes and the saved original process/stream/launch chain, then
works only on fixed saved records.

The forward analysis propagates finite may-reaching origin sets. Every join
takes the union of all possible origins. A read is must-defined only when
every origin is defined. After convergence the checker independently verifies
each predecessor/transfer equation and the equivalent intersection of
must-defined values across every reachable predecessor and the entry seed.

A separate backward kill/gen traversal must reproduce the exact forward
origin set at every consumer. Each result includes writer offsets, origin
kind and count class, every incoming predecessor set, and a conservative
origin-propagation witness. These witnesses are graph paths; they are not
claims that a single concrete input can realize a path.

| Boundary or instruction class | Abstract rule |
| --- | --- |
| Function entry | CF/ZF unknown; other flags outside this theorem |
| CMP, ADD, SUB | Fresh defined CF/ZF origins |
| Logical operations, including byte TEST | CF constant zero; fresh defined ZF |
| Verified 64-bit CL shifts | Keep count 0, count 1 and counts 2..63 |
| Shift count 0 | Preserve every incoming origin |
| Shift count 1 or 2..63 | Fresh defined CF/ZF origins |
| Normal CAS fallthrough | Kill prior tracked origins and generate unknown CF/ZF |
| RET or UD2 | End data flow; no continuation state |

All six arithmetic flags are treated as unconstrained after CAS. Only CF/ZF
are tracked explicitly; PF/AF/SF/OF receive no value or definedness theorem.
The rich decoder describes the actual CAS comparison flags, but this new
analysis deliberately discards them. A later CF/ZF consumer therefore needs
a fresh writer. It cannot inherit flags from before the atomic event.

The full CFG retains both alternatives of every branch, all seven UD2
endpoints and all three RET endpoints. No source guard, checked-shift domain
or preproof result filters a path. No helper CALL exists in this function.
MFENCE has an ordinary conditional normal fallthrough; this grants no physical
ordering or availability qualification.

## Raw metadata and integer handling

The checker validates the fixed opcode/flag forms and widths. It reconstructs
every direct rel8/rel32 control target from raw hex, including the short
alignment JE, and compares all 344 edges and every predecessor set to the
saved graph. This is a flags-specific data check, not a new general decoder.

The strict JSON parser rejects duplicate keys and retains unsafe integer
tokens and decimal metadata exactly. Only bounded offsets, sizes, widths and
rel8/rel32 fields use Number arithmetic. Wide u64 operand values are neither
rounded nor evaluated. The source-only parser itself has not yet been run.

[observe-f11-flags.mjs](observe-f11-flags.mjs) uses standard Node filesystem
and crypto APIs. It admits only captured, wholly verified new checker bytes
through a data URL. All original methods stay data files. It independently
reassembles the complete 1,919-byte saved function and requires identity
`718253bff54b6e6c2c86ab7cad76ffe5ea3b00d0`, then rereads all six originals
and both new sources. A success report requires the real original external
terminal, complete streams and no failure marker.

The observer tracks whether the new module import started and how many
analysis calls actually began. A preflight failure must not claim a checker
invocation that did not happen.

## Design provenance and differences

The complete previously adopted f31 method
`0f14a20190671cabe1882dabf16267955e05b2fc` was read as design source and
is included as [read-only text](design/previous-f31-flags-method.py.txt).
It is not imported or rerun. This is a fresh JavaScript implementation;
there is no claim of byte-equal Python-to-JavaScript functions or inherited
actual results.

[design-differences.json](design-differences.json) maps the algorithms and
records the changes: a complete single f11 report replaces the prefix/suffix
join, CF/ZF replaces the six-flag tracking domain, CAS replaces the callee
boundary, and the profile includes ADD, XOR, byte TEST, short JE and MFENCE.
The new observer verifies the original decoder's execution/launch/streams;
it does not independently reload the whole ELF or evaluate HIA.

Seven limited controls are proposed: four malformed-metadata refusals
(missing CF definition, omitted zero-shift preservation, hidden SETBE CF read,
and an altered short-JE target), plus three abstract-origin refusals (a join
with an unknown input, a zero-count shift with unknown input, and a read
immediately after the conservative CAS kill). None has been invoked in this
source stage.

## Custody and future first observation

[input-custody.json](input-custody.json) maps every original file to the fixed
18-member archive already retained by the f11 raw-decoder packet. This stage
only compares the saved manifest identities; it performs no restoration or
original-producer replay.

The frozen recipe proposes a fresh
`/tmp/heptakernel-8180-f11-flags-r-01` root with mode-0600 source/data copies,
a cleared environment, Node/V8 with a 384 MiB old-space budget, and a 60-second
external timeout plus five-second TERM-to-KILL grace. Inputs are capped at
2 MiB each and outputs at 8 MiB. The wrapper creates no subprocesses.

ROOT and the independent reviewer must first finish the frozen source review,
and a separate preparation must retain complete input/source identities and
fresh output/stdout/stderr paths. There is no permission here to invoke the
method, infer success from an environment update, retry unknown dispatch, or
overwrite an earlier original. A future unknown-origin result is HOLD with
exit 2, not success; every actual failure must remain preserved.
