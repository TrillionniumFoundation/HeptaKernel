# Build the native disk-init entry compilers

Start with a [source build of the three base compilers](disk-init-base-compilers.md).
The entry build uses its kernel authoring sources, the kernel executable
and the three existing project overlays. Use a fresh output directory on
an executable filesystem.

```sh
base="$PWD/build/base-compilers"
entries="$PWD/build/entry-compilers"
python3 -ISB tools/rebuild_disk_init_entries.py --base "$base" --output "$entries"
python3 -ISB tests/test_disk_init_entries.py --base "$base" --build "$entries"
```

Pass `--native-entry-compilers "$entries"` to the disk-init source build.
Add `--image DIR` to the test to compare the exported objects with
`DIR/native` in a completed build.

The original kernel compiler supports 10,000 instructions. The three
entry compiler programs contain 10,297 to 10,433 instructions. A
9,989-instruction HIA bridge program changes the kernel author's capacity
to 11,000 for this build. The original kernel compiler compiles the bridge
and the bridge compiles each entry program separately. All four compilers
reproduce their own executable twice. Every native compilation runs with
an empty PATH. Source generation still uses Python.

| Compiler | Executable bytes | Runtime object | Export |
| --- | ---: | --- | --- |
| `syscall-capture` | 907503 | `032-named.o` | `native_syscall_capture` |
| `user-frame` | 899791 | `035-named.o` | `native_enter_user` |
| `irq-user` | 907357 | `042-named.o` | `native_disk_init_irq_user` |

`entry-build.json` records each program, producer and executable digest.
The test compiles a new bridge and each successor, compiles the three
actual HIA entry programs, checks their raw ELF identities, applies the
HIA export writer, and verifies the named objects. The original entry
qualification procedures and release locks remain in place. The bridge
is a host build tool only. Full Linux acceptance remains **HOLD**.
