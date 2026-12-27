# Decode the three published clone_args layouts

The [typed HIA reader](../src/disk_init_clone3_args_v1.inc.hepta)
takes a 4 KiB user view and a byte count. The descriptor starts
at byte 64. It accepts the published lengths 64, 80 and 88 and
ignores all bytes beyond the chosen version. The
[Linux fork code](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/fork.c#L2935-L3027)
defines the version boundaries and the conversion of a stack
base and count into a downward-growing initial stack pointer.

Only the four-thread image's two reserved worker stacks are valid.
Stack bases 0x40005800 and 0x40004800 with length 2032 produce
the aligned tops 0x40005ff0 and 0x40004ff0. The flags are 0x50f00
with any subset of CLONE_PARENT_SETTID, CLONE_CHILD_SETTID and
CLONE_CHILD_CLEARTID. An enabled pointer selects one of the first
eight u32 words at 0x600000. Disabled pointers and other supplied
fields must be zero. Parent and child may share a word.

The reader returns zero on rejection. Otherwise bits 0–24 encode
the flags, bits 25–27 and 28–30 hold the parent and child word
indices and bit 31 selects the second stack. The enable flags
distinguish index zero from a disabled pointer.

## Repeat the host check

Use the yieldcall compiler from the [direct build](disk-init-wait-group-build.md).

```sh
python3 -IB tests/test_disk_init_clone3_args.py --compiler /path/to/yieldcall-2
```

The [test](../tests/test_disk_init_clone3_args.py) checks the native
Linux header layout at compile time, compiles HIA twice, checks
both object files against a pinned digest and calls the linked
reader with an independent Python byte model. The inputs cover
all flag and pointer combinations, both stacks, each individual
bit of every field and out-of-range view lengths.

The 8,796 trials include 967 accepted descriptors for each stack
and 6,862 rejected inputs. All input bytes remain unchanged.
This host check exercises only descriptor parsing. It does not
create Linux threads, use the host clone3 syscall, or verify a
guest kernel. Intermediate and larger lengths, arbitrary pointers,
other flags, signal handling and PID namespaces remain out of scope.
