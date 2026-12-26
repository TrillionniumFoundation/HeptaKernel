# Splitting the disk-init usercopy and file operation providers

The optional [builder](../tools/build_disk_init_file_ops_split.py)
partitions the [flock profile](disk-init-flock.md). Its 115 functions
were close to the 128-function limit for one HIA payload. The new
[interface](../src/disk_init_file_ops.inc.hepta) declares 14 calls with
at most six SysV register words each. The frame retains task control,
capture, dispatch, usercopy, the privileged terminals and calls whose
view arguments exceed that boundary.

| Unit | Compiler | Functions | Blocks | Indented operations | Imports | Source bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Original usercopy | Userviews | 115 | 793 | 5,525 | 19 | 338,664 |
| Split usercopy | Userviews | 60 | 442 | 3,506 | 33 | 232,803 |
| File operations | Disjoint | 72 | 436 | 2,477 | 2 | 132,923 |

The two closures preserve all 115 HIA function bodies byte for byte
and share 17 private definitions. The ordinary provider exports only
the declared operations. It imports native_vfs_open_packet and
vfs_open_syscalls for creation and openat2. The original context sizes,
descriptor tables, namespace, syscall ABI and return values stay the same.
The standalone link uses the compatibility bridge at slot 026, the
smaller frame at 075 and a new object at 102. The 102-object builds,
existing profile registry and default boot remain unchanged.

## Reproduction

~~~sh
python3 -I -S -B tests/test_disk_init_file_ops_split.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file-ops-split
~~~

The [test](../tests/test_disk_init_file_ops_split.py) checks the source
partition, rejects three invalid inputs, binds all ordinary imports,
verifies the linked usercopy text against its relocations, and repeats
the host file and access regressions. A Linux child compares advisory
lock behavior. With QEMU it exercises all nine file workloads on PC and
Q35, including full page and saved observation replay. Each board checks
292 syscall returns. This is an opt-in 103-object experiment. It does
not qualify the full kernel, prove cross-object stack bounds or change
the default build.
