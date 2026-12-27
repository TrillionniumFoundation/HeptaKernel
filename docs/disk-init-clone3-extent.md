# Validate the size and tail of a clone3 request

The [HIA helper](../src/disk_init_clone3_extent_v1.inc.hepta)
accepts the same 4 KiB view, descriptor offset and thread flags
as the [published-layout reader](disk-init-clone3-args.md).
It extends the reader to every count from 64 to 4,032 bytes,
including partial optional fields. It reads exactly the declared
optional bytes. Omitted bytes behave as zero.

The size checks follow [Linux fork.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/fork.c#L2935-L2965).
For extended input, the [Linux structure copying rules](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/uaccess.h#L379-L416)
check the unknown suffix before copying the recognized prefix.
The helper applies the same order inside the single mapped view.

| Condition in evaluation order | Internal result |
| --- | --- |
| View length differs from 4,096 | EFAULT |
| Size below 64 | EINVAL |
| Size above 4,096 | E2BIG |
| Size 4,033 through 4,096 extends beyond the view | EFAULT |
| Any declared byte after the first 88 is nonzero | E2BIG |
| Nonzero supplied byte in positions 64 through 87 | EINVAL |
| Unsupported base fields, flags, addresses or stack | EINVAL |
| Valid request | Packed flags, indices and stack |

Offsets in the table are relative to the descriptor. The helper
returns positive errno values. Every valid packed value is at
least 0x50f00. This host check covers argument processing only.
The one-page extent rule and zero-only optional fields limit
support to the fixed test image. Linux can handle other mappings,
flags and optional fields.

## Verification

```sh
python3 -IB tests/test_disk_init_clone3_extent.py --compiler /path/to/yieldcall-2
```

The [native test](../tests/test_disk_init_clone3_extent.py)
checks the Linux header offsets, repeats object compilation and
compares with a separate byte model for both stacks. It checks
all lengths through 4,097, larger u64 values, the first undeclared
byte, every position in the suffix, error priority and all prior
reader vectors. It verifies unchanged input bytes in 40,806
trials, with 9,004 accepted requests per stack, 15,794 E2BIG,
200 EFAULT and 6,804 EINVAL.
