# FIONREAD through the current Make entry points

Both newly integrated Make targets were executed against the current source
candidate and returned zero. The source baseline was `613c945`, with the exact
FIONREAD route, new tests and Make fragments, and four strict legacy-count
updates. The later `a871d2f` change contains only foundation evidence.

| Actual entry point | Result |
|---|---|
| `make test-hia-vfs-fionread-dispatch` | 11,196 complete-root calls, 4,336 prior-route checks, two native adapter controls detected |
| `make test-guest-native-vfs-fionread` | Four PC/Q35 runs: two positive runs and two detected wrong-provider runs |
| Identical user ELF on Linux | All return checks and 11 written-int checks pass |

Positive guest totals are 146 raw syscall captures and 132 common routes.
The scenario performs 40 ioctl calls: 36 FIONREAD commands and four invalid-fd
precedence checks with an unknown command. The host froze and reread 114 inputs;
the guest froze and reread 272. The latter includes the current diagnostic helper
and exact legacy test updates. The union contains 278 frozen source files.

The original development qualification and failed attempts are retained separately
in [native-vfs-fionread-integration-20261210](../native-vfs-fionread-integration-20261210/README.md).
This directory preserves the later actual Make invocations, all command logs,
native source and objects, complete host memory records, guest fixtures and
images, register and stage records, Linux receipt, all compiler controls, and
the exact source closures. Makefile and workflow bytes are retained separately
as the integration entry points.

The archive contains 3,415 files / 131,451,192 logical bytes. Its four parts
reconstruct exactly 7,836,268 bytes with SHA-256
`81d54e588489ac94030a399f2c5c178956d8c171f25e181e37aa9db6128ddc6b`.
Every original file and archived member was reread, including its byte length,
SHA-256 and POSIX mode. All files survived the subsequent executor reset.

```sh
python3 validation/native-vfs-fionread-main-20261210/verify_evidence.py
```

General faultable user copying, general ioctl behavior and full Linux acceptance
remain outside this component qualification. Full Linux acceptance is **HOLD**.
