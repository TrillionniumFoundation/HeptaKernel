# Typed kernel-buffer compiler qualification

The separate `hepta.hia.program.kernel-buf.v1` profile gives ordinary SysV
exports a two-word address/length transport for `readbuf` and `mutbuf`.
The complete source is `src/hia_kernel_buffer_compiler.hepta`. The pinned
selector compiler is its first native producer; all subsequent generations
are produced by the new HIA compiler itself, with an empty `PATH`.
The existing production compiler locks and default runtime are unchanged.

## Qualification boundary

`tools/bootstrap_hia_kernel_buffer.py` requires four byte-identical native
generations, the exact authored source, and the original capacity limits:
192 functions, 2,048 blocks, 11,000 operations, 16,000 relocation records,
2 MiB private workspace, and 1 MiB source/output. The corrected author has
143 functions, 1,991 blocks and 10,431 operations. Its flat source is 622,175
bytes. The executable compiler is 912,902 bytes, SHA-256
`b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a`.
An earlier compiler without the deferred-dependency refusal is retained as
predecessor evidence, not the qualified identity.

The new compiler must reproduce all 35 old operation objects and both
selector objects as complete identical ELF files. Two Core outputs and
three Core refusals are compared to the original selector compiler. These
37 kernel objects are compiled and compared; no privileged operation is
executed by this qualification.

The normal ABI campaign has 27 independently declared subjects and 745 calls:

| Campaign | Calls | Required observation |
|---|---:|---|
| One mutable view | 36 | Exact 32-byte fill, other allocated extents unchanged |
| Mixed narrow scalar/read view/mutable view/scalar | 324 | All six register words, exact copied/XOR bytes, full-width result |
| Every composition of six one-word/two-word arguments | 208 | 13 register layouts, weighted independent result, complete roots unchanged |
| Eleven scalar parameter/result types | 176 | Narrowing, signed extension, boolean low-bit and full 64-bit transport |
| Void result | 1 | Defined zero wrapper result |

All buffers occupy allocated 192-byte objects: a 64-byte prefix, 64-byte
payload, and 64-byte suffix. Logical view lengths are 0, 1, 7, 8, 31, 32,
33, 63 and 64. Every observation compares the complete object, including
unused payload and both surrounding byte regions. No inaccessible guard
pages, invalid addresses, intentional faults or modified instruction bytes
are involved. The oracle is ordinary Python arithmetic and byte comparison;
the subject bodies and the compiler are HIA.

Each subject is compiled twice with identical output. The structural
observer checks the complete ELF and the independent ordered signature
inventory. GNU ld retains the original complete `.text` and `.hia.kbuf`
bytes. Complete mapped text is compared before and after the campaign.
The existing instruction decoder and stack analyzer must admit each
ordinary export under the unchanged `(measured + 8) * 3 + 4096 <= 65536`
rule. Source inputs, native producers, tools and all output artifacts are
read back before PASS can be emitted.

The stack analyzer now recognizes exactly the original compiler's three
register-only signed scalar normalizations: `movsx rax,al`, `movsx rax,ax`
and `movsxd rax,eax`, including exact instruction bytes. It does not add
general `movsx`/`movsxd` admission. A separate decode-only campaign admits
those three forms with the same 40-byte fixture bound and refuses five
other forms involving RSP, RBP, R12, a memory source or a different source
register. No fixture instruction is executed by that campaign. All stack
capacity, margin, frame-access and control-flow rules remain in force.

Seven compile-only refusals cover oversized register signatures, four
views, a borrowed result, a flat module, omitted exports, a missing write
effect, and using the old Core profile for a typed buffer export.

## Metadata and dependency scope

The new section is `.hia.kbuf`, magic `HIAKBF01`, contract 7. It has a
32-byte header and 320-byte export records. This is a distinct export-only
structural contract: there are no imports or external relocations. It is
not accepted as an ordinary `.hia.abi` object by the existing native gate.
Mixed-profile composition remains unqualified.

The native author refuses both existing external-dependency count `w344`
and pending destructor-helper flag `w360` before exports are emitted.
The latter is necessary because the old generic author materializes that
dependency after export validation. This condition affects only the new
profile. The static reasoning does not claim an executed allocator or
destructor subject campaign.

The compiler still recognizes the existing kernel operations. This ABI
qualification gives no authority to execute those operations, no task
identity or physical-ownership proof, and no TLS hardware snapshot/commit
qualification. It does not add the default `arch_prctl`, process lifecycle,
or any other syscall. Full Linux acceptance remains **HOLD**.

## Reproduction

The dedicated GitHub workflow checks out Hepta at
`565ee9bb13c06e6aaf748611747617379b76c4c2`, reproduces the unchanged kernel
and syscall-capture producers, reproduces the selector compiler, and runs:

```sh
python3 -I -S -B tools/bootstrap_hia_kernel_buffer.py \
  --upstream .toolchain/hepta-kernel \
  --producer build/kernel-segments/compiler-3 \
  --kernel-compiler build/kernel-compiler/compiler-rebuilt-2 \
  --output build/kernel-buffer
```

`report.json` and its full artifact inventory identify the actual run.
The workflow separately binds every source input to the exact checked-out
Git blob and requires a clean repository. A retained earlier report is
never relabelled as execution of a later source commit.
