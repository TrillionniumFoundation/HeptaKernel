# Shared VM seed: conditional original-object stack bound

Static analysis of the seed's exact original object gives a component bound
of **12872 bytes**. The incoming caller's return address adds eight bytes,
giving **12880 bytes** from immediately before that call. The unchanged
capacity policy, `3 × bound + 4096`, requires **42736 bytes** for this
standalone component call.

| Existing reference capacity | Bytes | Component policy requirement | Reference margin |
| --- | ---: | ---: | ---: |
| Boot stack | 65536 | 42736 | 22800 |
| Syscall stack | 262144 | 42736 | 219408 |

These are component-only comparisons with the existing capacities. They do
not include the real enclosing caller's live frame or architectural entry,
exception and return frames. Neither a whole-runtime stack proof nor seed
runtime activation follows from these margins.

## Exact input and actual operations

The subject is the complete 39536-byte `original.o` produced by the already
retained two-call original-compiler run. Its SHA256 is
`6f628d64649250aa43feb1786d860dceaeb33649d8edfe471a9eddf85e94a2d5` and Git
blob identity is `13ceceffa442680fb84aed0a0da7feb6cdc942f9`. The local compile
report is the original 97144-byte blob
`a5c5b8da15f241dc1630867ca167406e8121072a`.

The source remains the frozen 54706-byte seed
`55575752a972bad512dfb0aec52dc80260ca6d60`. Its single exported signature is
`readbuf, mutbuf, u64 -> u32`, with five machine words, effects 14 and the
original views contract 1. The static object parser binds the full original
38431-byte text and 352-byte `HIALVW01` metadata, including the actual mixed
parameter IDs `[6,7,1]`, result ID3 and final contract word1. It does not
substitute an all-view descriptor for this signature.

There are two retained read-only objdump invocations: one records the tool
version, and one disassembles the original object. Both returned zero with
empty stderr. The tool's exact 396336-byte executable is fixed by SHA256
`96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`.
Their complete command streams and the original static-discovery report are
retained. The final analyzer consumes those exact streams without invoking
objdump again.

The stack work performed **zero** compiler or linker invocations, subject
calls, native-library loads, prelink entries, privileged subject executions
or guest runs. The original object is only read. The Python analysis does
not pass HIA text, object bytes or disassembly to an execution API.

This evidence binds one actual local compile receipt. It does not fabricate
a second independent receipt or attach a CI label to a generic local report.

## Unchanged analysis basis

The checker byte-loads the previously reviewed component-analysis utility
`6e9e75f1a4e3293e481e36c28636c350fd8a39bc`. It reuses that utility's original
ELF parser, Analyzer loader, frame inspection and call-chain composition.
The utility bytes are verified before those same Python bytes are compiled;
there is no import-cache or old-pyc lookup.

The original boot-stack analyzer remains the complete 32251-byte source
`21dc285a6edaff200e0207a59ad6c95a097646c6`, SHA256
`bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`.
The loader selects its unchanged eight definitions, eight constants and
single future directive, checks their complete global closure and records
every selected node's original source span and AST identity. The whole
selected AST SHA256 is
`86f4c3578d3b6619009999899fb2de5fa032e09a8b37dd69957a2efa24b511c4`.
No part of the runtime builder or whole original analyzer module is imported.

The original policy is also unchanged, blob
`69d99ca24efd3b8eae23675a713657bfe5342869`: multiplier3, extra reserve4096,
synchronous scope and separate fault/syscall/IRQ capacities. No stack budget
or admission condition is relaxed.

## Complete text and call coverage

The analysis covers all **5987 instructions**, all **16 machine functions**
and all **115 direct CALL sites** in the original text. The fifteen HIA
source functions and their order are fixed; the final sixteenth function
is the original SysV export wrapper. The native call set consists of all
114 source-local calls plus that wrapper's call to the private entry at
text offset0.

Every instruction's raw bytes are compared with the corresponding complete
text slice, with no gaps, overlaps, truncated instructions or unlisted
suffix. Every direct control target is checked against the raw instruction
encoding and a decoded instruction boundary. Calls must target the fixed
function entries; ordinary branches must stay within their function.
Source/object call multiplicities and the complete ordered call list of
each source function both agree.

All original instruction addresses are in the syntactic closure of the
public export. There are no unexplained functions, indirect calls,
cross-function branches, recursive calls, unknown stack effects or
inconsistent stack merges in this observed object. The unchanged analyzer
rejects unsupported instructions or stack effects; a successful result is
not obtained by omitting such paths.

All **32 UD2 sites** remain explicit trap boundaries. No UD2 is executed.
The bound stops before exception entry, so it does not allocate credit for
an interrupt, exception handler, IST switch or fault recovery.

## Return addresses and the maximum chain

For each of the 115 sites, the recorded equation is

`caller live stack debt + 8-byte CALL return address + callee bound`.

Each function's bound is the maximum of its own fixed frame and all those
call-site totals. The own-frame value includes the saved RBP. The original
frame-allocation immediates, stack-probe reads, frame accesses and balanced
return paths are checked by the unchanged analyzer and frame helper.

The maximum chain is:

| Function | Own frame | Bound including descendants |
| --- | ---: | ---: |
| SysV export wrapper | 120 | 12872 |
| Private seed entry | 2536 | 12744 |
| `elf_accounting_admit` | 7912 | 10200 |
| `read64` | 744 | 2280 |
| `read32` | 744 | 1528 |
| `read16` | 776 | 776 |

These six own frames total12832 bytes. Five internal return addresses add
40 bytes, yielding12872. The incoming external return address is counted
once more, outside the component, yielding12880. The policy calculation is
therefore `3 × 12880 + 4096 = 42736`.

The bound follows the complete syntactic control-flow graph. It does not
claim that every conservatively combined branch is feasible for one input,
that the loops terminate, or that the generated arithmetic and memory
values implement all source semantics.

## Evidence custody

The formal report is retained as the original bytes:

* Path: `/tmp/heptakernel-8180/results/shared-vm-seed-component-stack-v1/report.json`
* Size: 256674 bytes
* SHA256: `dbfbf68993c0c3a8fad3f9eddc6f466304292997e472abd00853e847e821f96d`
* Git blob: `3e2cdad058f60d9b143fd4261a0685c216db9a79`

It includes the complete original text hex, all function spans and peaks,
all115 call-site equations, all direct branches, every UD2 boundary, the
ordered source/object call relation, the fixed Analyzer AST closure and
90 input/tool/saved-output identities. Every identity was reread at the end,
along with the complete retained compilation-directory file set. The final
JSON is written once and read back byte-for-byte; an unverified report
created by the checker is removed on failure.

The decoded instruction stream, original objdump streams, static-discovery
receipt, original inspection script, checker, document and independent
review are separate deliverables. The compile-evidence manifest
`c7df19a5ae1351d84721851b1e3c9c563170b02e` retains the complete original
compile artifact archive, source inputs, compiler inputs and object/ELF
transports. No binary or original report is reconstructed through a JSON
number roundtrip.

## Independent read-only review

The independent review is frozen as blob
`42fc1917b07b21bfc0da4f6ea899e92ce2931ae2`. Its separate read-only
recalculation script is `bd60a03fa3ecca59237acb5dc5c86f28047a1327`. The
reviewer reread all 90 bound files, the complete original text and the
saved instruction stream, then independently checked all 16 frame bounds,
115 CALL equations, 149 ordinary branches, 32 trap boundaries and the
ordered correspondence with 114 source calls. The reported component
bound, single incoming return address and original policy requirement
agreed exactly. The review found no blocker.

The reviewer did not execute this checker, the original Analyzer, objdump,
a compiler or a subject. This is an independent static source and saved-
evidence review; it supplies no additional native execution or CI receipt.

## Conditional boundary

The entry assumptions remain explicit: exact immutable x86-64 long-mode
code, a supported SysV call with incoming RSP8 modulo16 and a valid return
address, a canonical nonwrapping adequately backed exclusive stack, and
the seed ABI's complete stable roots with the required mutable/read alias
and active-stack disjointness. Asynchronous events and concurrent mutation
are outside this synchronous component calculation.

The narrow unchanged analyzer, Python runtime/standard libraries and the
recorded fixed objdump rendering remain trusted. This calculation is not a
formal model of every CPU instruction or a proof of physical memory safety.
It supplies no actual seed return, initialized v2 PMM/books/brk/publication,
MM authority, resource-limit owner, lifetime pin or default boot wiring.
Whole caller and architectural stack qualification remains to be performed
on an actual integrated image. Full Linux acceptance stays **HOLD**.
