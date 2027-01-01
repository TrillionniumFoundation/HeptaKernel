# Native HIA prepared anonymous-init caller

The cold shared-VM path needs to call
`native_disk_init_prepared_shared_anon_init_v1` with its original privilege
effect and three borrowed views. The released AnonCall profile admits only
`native_disk_init_anon_init`; VMViews has another terminal allowlist. This
isolated profile supplies the missing interface without changing those
compilers or the ordinary native gate.

## Complete name and interface

The prepared initializer's name is 45 bytes. The inherited matcher accepts
four 64-bit words, representing at most 32 bytes. The new overlay first
checks the complete token length, then compares the first 32 and final 13
bytes separately. Both comparisons use the original matcher with bounded
shifts. No prefix, alias or truncated symbol is admitted.

| Property | Value |
| --- | --- |
| Payload profile | `hepta.hia.program.panoncall.v1 selfhost_elf` |
| Compiler profile | `hepta.hia.panoncall-compiler.v1 selfhost_exec` |
| Metadata section / magic / contract | `.hia.pabi` / `HIAPAW01` / 11 |
| Sole privileged import | `native_disk_init_prepared_shared_anon_init_v1` |
| Parameters | `readbuf, readbuf, mutbuf`, type IDs 6, 6, 7 |
| Result and effects | Full `u64`; privilege, read, write, trap; mask 30 |
| Machine arguments | Six words, three pointer/length pairs |
| Payload / compiler-source capacity | 8,192 / 10,240 instructions |

The full name, parameter types, arity, result and required effects are checked
before object emission. Borrowed-view, transitive-effect and disjoint-loan
checks remain in the native compiler. Unknown privileged imports, including
the old initializer and publication/zero terminals, are rejected. The new
payload has no raw hardware instruction support.

## Native construction and actual qualification

The authoring source measures 139 functions, 1,885 blocks and 10,124
instructions, within the unchanged selected capacity. Its compiler-only
bridge measures 9,921 instructions, within the older 10,000 limit. Existing
payload and compiler-source capacities remain unchanged.

The pinned Hepta authoring checkout is
`f33d8da316de8fdf27b504371f1a5310997ff548`. Original selected compiler closures
were restored through their unchanged validators. The original Disjoint
compiler was also rebuilt through four native stages to recover its exact
authoring-layout evidence; its original lock reproduced unchanged.

The new profile passed a candidate construction and a separate fresh released
construction. Each performed one bridge successor rebuild and three full
native successor rebuilds with an empty `PATH`. All four full executables
were byte-identical:

- Size: 881,870 bytes.
- Compiler SHA-256: `c683f77a9dcdecbb51f8c69308e134a48366ab660fdafb78600660bff7208f2f`.
- Generated lock SHA-256: `48316104e94fb4882df53aba701d6afcf580c26b0e0addcd02d4454a0ea32144`.
- Source closure: 70 files, including 20 preserved existing compiler locks.

| Check | Actual result per successful construction |
| --- | --- |
| Invalid source compilations | 141 rejected |
| Long-name admission | All 45 single-byte mutations, six truncated names and one extended name rejected |
| Capacity boundaries | Eight accepted limits and eight rejected first successors |
| Metadata and relocation mutations | 33 rejected without executing altered objects |
| Existing ordinary-profile fixtures | Six byte-identical object pairs |
| Existing Disjoint self-rebuild | Byte-identical to its original release |
| Borrowed-view transport | 16 native calls; six ABI words, full result width and complete roots checked |
| Ordinary native gate | Accepted ordinary control; rejected privileged and import-free new-format objects |

The transport calls use an explicit arithmetic HIA double. They establish ABI
transport, high result bits and linked-text preservation, with zero actual
prepared initializer calls and zero guests. The structural observer remains
separate from the ordinary gate; `.hia.pabi` is never relabeled `.hia.abi`.

All four new Python authoring/qualification entry points also rejected `-O`
and `-OO` before creating output or changing source/lock bytes, modes or
modification times: eight observed refusals.

## Release and replay

The exact generated lock is
[`compatibility/hia-panoncall/toolchain-lock.json`](../compatibility/hia-panoncall/toolchain-lock.json).
Consumers must call `bootstrap_hia_panoncall.validate_compiler(directory)`
before using `directory/compiler-rebuilt-2`. It rejects a candidate-only
report, rechecks native fixed points and source snapshots, and binds every
retained artifact to the released lock.

The [CI workflow](../.github/workflows/native-hia-panoncall.yml) reproduces
the original producers from pinned Hepta sources, reproduces the original
AnonCall release, then rebuilds this released profile. A local PASS does not
stand in for a completed hosted workflow run.

The [retained evidence](../validation/native-hia-panoncall-20270101/README.md)
includes the original failed first attempt, successful candidate and released
trees, original producer qualifications, compiler outputs and transport
observations. The first attempt stopped before compiling the new compiler
because a minimal restored Disjoint closure lacked its authoring-layout
report. Rebuilding the original producer recovered that input; the original
failure remains recorded.

## Runtime integration

The cold caller must bind the actual accepted ELF and protected system owner,
the original ordinary brk producer, the exact prepared initializer and its
full dependency closure. Its final image must preserve contracts 11, 3 and 1,
each original text range and every declared relocation, then satisfy the
complete runtime stack and guest gates.

This release closes exact-name/effect admission. It does not by itself
install syscall 12, establish physical ownership, publish page tables, adopt
a new default image or close Linux compatibility. Full Linux acceptance
remains **HOLD**.
