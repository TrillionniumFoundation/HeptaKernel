# Fixed complete f10 decoder source

This packet freezes a new data-only raw decoder for the fixed f10 interval
`[25073,27612)`: 400 instructions and 2,539 bytes. It has **not been invoked**.
The saved-listing inventory and AST/input preflight are separate preparation
observations. They are not a decoder result or a callee proof.

## Scope

The method retains all 24 previously reviewed raw/parser/I/O definitions
(30,514 bytes) and 1,304 bytes of common constants from the fixed c225 source.
The complete unchanged middle is compared before and after the new source
partition. No ISA extension, old module import, target execution or guest call
is introduced.

Raw bytes establish every instruction boundary before the saved assembly
operands are parsed. The historical operand change at 27047 is explicit:
old target 20002 becomes f38 at 70373. The calls at 27404 and 27530 continue
to name f11 at 18083 and f12 at 22013. All other f10 instruction bytes and
operand records must agree unchanged. The full old listing and the three
historical rel32 replacements still reconstruct the complete current object.

The expected graph has 403 internal edges, three external call edges and
three architectural return boundaries. Each call continuation explicitly
requires that its callee returns normally. Encoded destinations and saved
callee-entry bytes do not establish argument passing, return values, effects,
stack ownership, runtime admission or callee correctness.

## Prospective observation

The frozen recipe uses a cleared environment, CPython `-I -S -B`, a 60-second
TERM timeout and a 5-second KILL grace. Five existing complete input files are
read as data, together with the new method itself. Fresh output and capture
paths prevent reuse of another observation. Outputs use exclusive 0600 writes.

Acceptance requires the unique original exit-zero terminal, complete stdout
and stderr, absence of a failure marker, all six complete postreads, and all
421 finite data controls. A partial report or this source packet cannot replace
that original outcome. Full independent source/recipe review comes before the
first invocation; no automatic retry is configured.

The machine/HIA relation for all three calls, normal primitive assumptions for
f11/f12, physical mapping and isolation, CET, interrupts and concurrency remain
separate obligations. All seventeen whole-system gates remain open.
