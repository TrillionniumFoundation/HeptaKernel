# Native F_SETFD and real file-exec consequences

The final three-target Make execution passes native host checks, raw-SYSCALL
guests and actual file-backed exec guests. The latter retain their existing
capture profile. This checkpoint does not combine native raw capture with exec.
Full Linux acceptance remains **HOLD**.

| Scope | Executed evidence |
| --- | --- |
| Native differential calls | 3940 complete saved/reply/state comparisons |
| Actual native lifecycle | 24 open/dup/close/reuse steps |
| Protected memory | 28 calls, including successful setters with the unrelated tail inaccessible |
| Compiled host controls | Nine normally returning semantic defects detected |
| Independent native review | 272 total calls: 264 ordinary and eight protected setters |
| Actual guests | 12 PC/Q35 runs: four positive and eight compiled controls |
| Positive CPL3 calls | 270: 154 native raw-capture calls and 116 calls using the existing exec capture |
| Positive fcntl effects | 146 native fcntl calls, 60 setters, two actual successful execs and ten failed exec requests |

`custody.json` binds the complete reports, executing source/object/text hashes,
original Make command and logs, and development failure. `originals.tar.xz`
contains 846 regular payload files plus `MANIFEST.json`. Its SHA-256 is
`ecf4422aca5afba1f677cfba58a807403eca7b3a57eab6699c9ad8c173bdf90e`.
The original source, executing shared object, native objects, actual boot
images, complete state snapshots, CPU traces and Linux references are retained.

`independent-review.py` and its report execute byte-constructed ABI cases
without importing the campaign oracle. The 272-call total already includes
the eight protected setters. `root-readback.json` records a second reader's
complete archive verification, all 23 host/119 basic/134 exec input hashes,
the exact source adapter binding and independent review identities. The later
main Make/CI receipt adds no execution credit.

The initial external pointer inspector wrongly assumed low-half addresses.
The established legacy LSTAR profile actually supplies high-half supervisor
aliases. Its failed report and original bytes remain in `prior-pointer-check/`
inside the archive. The corrected inspector binds exact linked addresses;
the production HIA source was unchanged.

The [component contract](../../docs/native-vfs-fcntl-syscalls.md) gives full
reproduction commands. The top-level Makefile now includes the new make
fragment, so its direct targets need no second `-f` option:

```sh
make test-vfs-fcntl-syscalls test-guest-native-vfs-fcntl-syscalls \
  test-guest-native-vfs-fcntl-exec \
  HEPTA_COMPILER=/absolute/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/syscall-compiler \
  QEMU=/absolute/qemu-launcher QEMU_BINARY=/absolute/qemu-system-x86_64
```

Use new output directories. The raw-capture/file-exec guard remains intact;
the actual exec fixture copies the established 120-byte capture into a
128-byte saved view and passes the canonical 8992-byte prefix while observing
all 9024 bytes. F_GETFL/F_SETFL, general fcntl commands, unbounded descriptor
ownership, concurrency and full Linux syscall coverage remain open.
