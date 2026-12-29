# Ordinary vector and stack prerequisite for default-layout exec

## Boundary

`src/disk_init_production_exec_vectors_v1.hepta` supplies the missing ordinary
argv/envp scan and private initial-stack materialization for the default
`0x40000000` code / `0x40002000` stack layout. It is a new native HIA
component. It is not yet a default syscall 59 route or live image publisher.

The entry takes an immutable captured request and a disjoint mutable private
result. It performs no host syscall, privileged instruction, user-memory
access, mapping change, descriptor close, executable-pin update or return-frame
selection. It cannot make a process exec by itself. The caller must still
capture the input correctly, bind the entry to an admitted candidate, retain
freshness and exclusive ownership, and perform the eventual live transaction.

This component does not replace the existing image or FD plan. It is intended
to compose with their private results. The original privileged re-exec owner
and all default production files remain unchanged.

## Derivation and native ABI

The author tool retains twelve complete vector/stack function bodies from
`src/vfs_exec_image.hepta`, whose Git blob is
`93c7c790873be5738df4d76e6411c072a6a0154d` and whose SHA-256 is
`1e70fed7eb3f7709f26a43e1a3d90e5a22d15ffd43ea0a41199dcc98faded39f`.

The explicit adaptations replace raw scalar roots with borrowed views and
byte-buffer transport; use the default virtual stack and PHDR addresses; and
pack private slot/data offsets into one scalar for two helpers so their
expanded borrowed-view calls still use at most six machine words. The
captured source window remains `[0x600000,0x601000)`; it is not accidentally
expanded to the new stack address.

New shape/request checks and a private result header surround the retained
algorithms. The new path always uses the vector layout, including zero or one
argument; it does not use the old single-argument legacy stack shortcut.

The exported entry is
`native_disk_init_production_exec_vectors_v1(readbuf,mutbuf) -> u64`,
with effects read/write/trap. It has four machine argument words, no imports,
one ordinary ABI record and zero external relocations. All executable bytes
come from the pinned disjoint compiler. The builder retains double identical
compiles under empty PATH, the original native prelink gate, sealed immutable
link inputs, complete linked text/metadata binding and transitive stack
measurement. Standalone stack capacity does not qualify the future runtime
callback stack.

## Exact input and output

The input is 4152 bytes. Its first seven little-endian u64 words are:

| Offset | Meaning |
| --- | --- |
| 0 | Version 1 |
| 8 | Exact full syscall number 59 |
| 16 | argv vector address |
| 24 | envp vector address |
| 32 | Admitted entry in the default 4096-byte code page |
| 40 | PHDR address, exactly 0x40000040 |
| 48 | Reserved zero |
| 56 | Start of the complete immutable captured 4096-byte legacy user window |

The caller owns and freezes the capture throughout the call. An entry address
inside the code page is only a shape check here; candidate ELF admission is a
separate owner's responsibility.

Every vector word and string byte must fit in the captured window before it
is read. Null vectors are accepted. Empty argv is normalized to one empty
argument; null or empty envp stays empty. Repeated and overlapping pointers
refer to the immutable snapshot. Each occurrence consumes its own copied
string bytes in the result.

The result is 4224 bytes: a 128-byte header followed by one 4096-byte stack.
The header contains READY, version, input/output sizes, argc, envc, total
string bytes, the 16-byte-aligned RSP, entry, PHDR, the encoded vector plan,
and five reserved zero words. READY is `0x3130305658454b48`.

The private stack contains argc, argv pointers and its null terminator, envp
pointers and its null terminator, and the bounded auxiliary vector:
AT_PHDR, AT_PHENT=56, AT_PHNUM=2, AT_PAGESZ=4096, AT_ENTRY and AT_NULL.
The strings occupy the high end of the page. All unused stack and header
bytes are zero. This is the existing bounded auxiliary contract; a general
Linux auxiliary-vector contract is not claimed.

## Refusal and publication rules

| Condition | Full u64 return |
| --- | --- |
| Wrong root lengths or request header/layout | -EINVAL |
| Any vector word or string byte outside the captured window | -EFAULT |
| Per-vector copied strings exceed 4096 bytes, or complete stack cannot fit | -E2BIG |
| Complete private stack and header | 0 |

Shape, header and scan refusals preserve every input and output byte. This
includes an old READY result already in the output buffer: failure does not
invalidate it and does not authorize its use with the refused request.

On success the owner clears the complete private output, materializes the
stack, writes its header and writes READY last. READY is an ordinary private
store, not atomic live publication or a lock. No fresh-process or user-memory
provenance can be inferred from the result alone. A future outer transaction
must retain and validate its captured inputs before committing.

## Native execution and saved readback

`tests/test_disk_init_production_exec_vectors_v1.py` calls the compiled
ordinary HIA entry through its actual native ABI on disjoint guarded
allocations. Its separate Python byte model derives the entire stack from
the captured inputs; it does not evaluate the production HIA or native result
to construct expected bytes.

The workload includes varied argument/environment counts, empty strings,
null vectors, repeated pointers, exact stack capacity, E2BIG boundaries,
unaligned end-of-window vectors, string boundaries, noncanonical pointers,
full-width request/length checks and reused output allocations. It compares
the complete input, output and all guards. A failed call after a successful
call must retain that actual prior READY result.

Two source controls are independently recompiled, admitted, linked and
called: one returns a wrong AT_PHDR value; the other omits empty-argv
normalization. Both normally return zero. The full-byte observer must reject
their actual output.

Saved replay checks the original qualified native build and re-derives every
complete guarded buffer result from the recorded seed and inputs. It does
not count another native execution. This evidence concerns an ordinary
component; guest executions and actual image replacements remain zero.

## Reproduction

```sh
python3 -I -S -B tools/author_disk_init_production_exec_vectors_v1.py

python3 -I -S -B tests/disk_init_production_exec_vectors_v1_build_support.py \
  --core-compiler /absolute/toolchains/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/toolchains/disjoint \
  --output /absolute/new-native-build

python3 -I -S -B tests/test_disk_init_production_exec_vectors_v1.py \
  --native-report /absolute/new-native-build/report.json \
  --output /absolute/new-native-observations

python3 -I -S -B tests/test_disk_init_production_exec_vectors_v1.py \
  --replay-report /absolute/new-native-observations/report.json \
  --output /absolute/new-saved-replay
```

All paths must be fresh for a new run. The author command without --write
checks the retained derivation against the committed HIA source.
