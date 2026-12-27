# Native callback normal/terminal completion v1

The isolated candidate moves the completion decision and terminal exit
publication into one HIA owner. Its six scalar arguments are the captured
frame address, runtime address, process-state address, complete bridge result,
kernel interval start, and kernel interval end. It uses the existing pinned
`kernel-tlb.v1` compiler; no compiler change, machine-byte literal, import shim,
or pointer-to-buffer conversion is introduced.

`src/disk_init_callback_complete_v1.hepta` contains four HIA functions. The
public f0 owns classification and publication, f1 validates the two memory
intervals used on the selected path, and f2/f3 read or write complete words as
two explicitly ordered 32-bit accesses. In this internal caller those accesses
target ordinary, admitted kernel RAM. The operation names `x86.mmio.read32` and
`x86.mmio.write32` do not establish authority to access a hardware device.

## Caller and lifetime contract

The selected caller is the existing single-BSP, nonreentrant disk-init SYSCALL
callback. It has exclusive access to its frame, runtime observations and
process state. Architectural capture supplies the actual 160-byte frame on
the fixed syscall stack; `captured_frame` holds that same address. The linked
caller supplies the real `__kernel_start` and `__kernel_end` symbols. The
current image keeps these roots in its admitted supervisor identity mapping.
Interrupt exclusion, actual backing RAM, mapping lifetime and root ownership
remain premises of that caller and the image's resource admission.

Before touching a selected root, HIA checks that both used addresses are
eight-byte aligned, both complete intervals lie in the supplied nonempty
kernel interval below or at 1 GiB, addition does not wrap, and the intervals
are disjoint. Adjacent intervals are accepted. The normal path checks the
160-byte frame and 512-byte runtime; the terminal path checks the 32-byte
process state and 512-byte runtime. Unused roots are not accessed or required
to be valid. An invalid selected pair returns full-width `-EINVAL` without
reading or writing either root.

The scalar interface is internal to this kernel candidate. It does not accept
untrusted userspace addresses, authorize arbitrary caller-supplied memory, or
replace general usercopy. Split dword reads/writes are not atomic 64-bit
transactions. This owner provides neither SMP synchronization nor tolerance
for concurrent root mutation, nested entry, or mapping removal.

## Exact completion behavior

Bridge classification preserves the original dispatcher's low-32-bit rule.
Every error whose low word is neither zero nor 16 is returned with all 64 bits
unchanged, before any root validation or access. A high word does not change
the classification of low zero or low 16.

| Selected path | Ordered native effects | Return |
| --- | --- | --- |
| Normal | Publish phase 13; copy frame word at 112 to runtime word at 112; increment runtime return count at 40 with u64 wrap; publish the captured frame address at 200; publish phase 11 | 0 |
| Terminal | Copy process word at 8 to runtime word at 216; copy process word at 16 to runtime word at 224; publish phase 16 | Canonical 16 |
| Bridge error | No memory read or write | Original complete bridge status |
| Selected-root refusal | No memory read or write | Full-width -22 |

Normal completion leaves the process root untouched. Terminal completion
leaves the captured frame untouched. All runtime bytes outside the specified
fields remain unchanged. Publication effects are ordered within one call;
they are not rolled back after an external hardware fault.

## Derived assembly caller

`tools/author_disk_init_callback_complete_v1.py` derives the candidate from
the exact fault-controls runtime102 caller SHA-256
`71a4ee3e3101c829bd54d4ffd3494f5b361561f7e2d4549ef678d84856bd0d07`.
The two edited spans replace the old dispatch arguments/CALL and remove the
direct assembly exit-publication arguments/CALL/guard. The original
full-width action comparison, fatal-status branch, captured-frame reload and
saved-register return epilogue remain. Terminal action 16 reaches the same
CLI/HLT loop after HIA has published the exit record.

The complete inverse reproduces every parent byte. Assembly CALL sites drop
from 26 to 25. The complete fault transport, rodata, data and BSS remain
unchanged. The candidate source has SHA-256
`366d0e4cf1e5147b5832181045cda72e2654d7cd5aeeb81b962c3c6bf9f869ac`.

The original runtime102 sources, providers and default build selection remain
separate retained inputs. This candidate must receive its own linked-image,
transport, stack and guest qualification before adoption.

## Native qualification and reproduction

The final r3 host run passed all 274 actual calls. It records 35 normal
completions, 163 terminal publications, 24 opaque bridge-error returns and
52 selected-root refusals. The 222 applicable cases also matched 385 actual
calls into the exact original native providers. All 274 complete 4 KiB
after-pages matched the independent oracle. The retained report is
[`validation/callback-complete-v1-native-20261227/report.json`](../validation/callback-complete-v1-native-20261227/report.json).

The native test compiles the source twice using the pinned compiler digest
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`
with an empty PATH and compares the complete objects. The raw object is
4,816 bytes. The only object transformation renames f0 to
`native_disk_init_callback_complete_v1`; complete text remains identical.
The host library is checked against the entire object, and its loaded text
is read before and after execution.

The test reserves a low-address writable page between two PROT_NONE guard
pages using MAP_FIXED_NOREPLACE. Each case starts with an independently
generated complete 4 KiB page. The full after-page and return value must
match the independent oracle. Tests include every nonzero alignment residue,
exact interval endpoints, touching disjoint roots, wrapping addresses,
overlapping roots, high-word statuses, u64 counter wrap, opaque errors with
all roots invalid, and a protected unused frame or process root.

The unchanged original dispatch, finish and exit-publication objects can be
supplied for an additional native differential comparison. Their whole
linked text is bound, including the original dispatch-to-finish relocation.
The saved JSONL gzip retains every complete before/after page, argument and
return value. Native tests execute ordinary memory operations in the host;
they do not establish architectural privilege-transition behavior.

The measured native export stack requirement is 3,240 bytes. Adding the
existing 224-byte callback prefix and eight-byte return address gives a
3,472-byte conditional peak. Under the unchanged three-times-plus-4096 policy
that requires 14,512 bytes of the existing 262,144-byte syscall stack. This
component bound still requires exact transport binding in the complete
candidate image; it is not the whole-runtime stack proof.

```sh
python3 -m unittest discover -s tests -p test_disk_init_callback_complete_v1.py -v
python3 tools/author_disk_init_callback_complete_v1.py --check
python3 -I -B tests/test_disk_init_callback_complete_v1.py \
  --compiler /absolute/path/to/pinned/kernel-compiler \
  --output /new/native-output \
  --reference-objects /original/callback-dispatch.o \
    /original/callback-finish.o /original/exit-publish.o
```

The original host run that reached compilation but failed while assembling
the caller because the host's `/tmp` quota was full is retained separately.
The test now supplies its own output directory as the C assembler driver's
temporary directory. This environment correction changes no HIA source or
native operation.
