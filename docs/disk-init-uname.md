# Normal x86-64 uname through the disk-init frame bridge

The opt-in [bridge extension](../src/disk_init_uname.inc.hepta) routes syscall
63 through the [existing HIA provider](../src/x86_uname64.hepta). The
[composer](../tools/build_disk_init_uname.py) preserves the credential routes
and the entire original uname function bodies. It reproduces the original
frame object before rebuilding slot 26. The other 101 native objects, assembly
and linker script come from the runtime102 evidence archive.

The normal single-process guest has a fixed initial UTS identity. The six
65-byte, zero-padded fields are `Linux`, `hepta`, `7.3.4-hepta`,
`#1 HeptaKernel HIA`, `x86_64` and `(none)`. The release identifies the
compatibility target. It does not certify execution of upstream Linux.

The snapshot constructor initializes all 390 bytes in the exclusive per-call
staging arena, at frame-context offsets 320 through 709. It ends the mutable
loan before the bridge borrows that record and saved128 as separate read-only
inputs. The provider writes to RDI within the fixed user window starting at
0x600000. The snapshot remains in scratch on both success and EFAULT. A
refused address leaves all user bytes unchanged. Normal frame completion
publishes the full result to RAX. Namespace, packet, canonical file state,
execution pin and process record remain untouched.

## Reproduction

Supply the disjoint compiler and QEMU launcher with a fresh output directory.

```sh
python3 -I -S -B tests/test_disk_init_uname.py \
  --compiler /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/uname-guest
```

The [host checks](../tests/test_disk_init_uname.py) exercise the full native
usercopy entry with dirty scratch, varying high RAX bits, complete context and
canary checks. Every valid byte alignment succeeded (3,707), 394 refused
addresses returned EFAULT, and four stopped-task cases had no effects. The
inherited credential and identity tests passed on the same library.

Each of PC and Q35 executed nine uname requests (four successes and five
faults), two other returning syscalls and one exit from an ext2 init program.
The stopped guest's entire data page, syscall counts, fault record, terminal
CPU and exit status 42 were checked. Both saved QMP replays passed. The
observed data page SHA-256 on both boards was
`7f6cddb4f1dfaf5fab6f56aec8af0e39685cbafb20b1dacbc52a76a6b9a44cdf`.

The default image is unchanged. Mutable UTS namespaces, personality
overrides, partial user-copy faults, multi-task synchronization and a fresh
whole-image stack proof remain open.
