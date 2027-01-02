# Frozen source for the actual prepared-heap campaign

This directory holds the immutable 611-file source baseline used by the
[actual CPL3 heap and scalar usercopy qualification](../../docs/prepared-heap-cpl3-usercopy-v1.md).

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `frozen-source-base.tar.xz` | 1,332,380 | `4ce12f0b45ec53343100e64d769f55c3f8caf1ba8fc969004c559bad9b1b050b` |

The archive contains 611 regular files (13,127,431 bytes) and four directories.
Its complete member inventory, modes, sizes and hashes are checked by
`tools/restore_disk_init_prepared_heap_inputs_v1.py`. The source inventory
canonical JSON SHA-256 is
`9190663ec8f64434f370c16d5cb8b9d1a2510b24d3ece812741c216ead997637`.

The restorer adds the ten exact current campaign files listed in
`compatibility/disk-init-prepared-heap-inputs-v1.json`, producing 621 source
files in a fresh isolated directory. Git checkout mode 0644 is accepted for
the overlay transport; the restored overlay keeps its recorded mode 0600.
No baseline source is overwritten.

The three runtime inputs come from the separately retained
[`prepared-runtime-stack-recovery-v2-20270101`](../prepared-runtime-stack-recovery-v2-20270101/README.md)
archive: the original build report and both exact ELF images. Restoration checks
all 496 native-evidence members before extracting those three files. It does
not restore original absolute paths or execute files in either archive.
The campaign then performs new guest executions using the retained runtime120
image; it does not assign credit for reexecuting a historical whole-runtime
builder.

A download of Git blob `159fca68820b962cb51e56506a96a3c91b5e8ad2`
independently reproduced the complete compressed-file SHA-256 above before
this tree was published.
