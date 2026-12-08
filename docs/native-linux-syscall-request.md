# Native Linux x86-64 syscall request normalization

The separate HIA adapter closes the syscall-number conversion gap at the
request boundary. Linux x86-64 entry sign-extends the low 32 bits of the
captured number before dispatch. The previous bounded I/O owners deliberately
compare their complete u64 request number. Passing raw RAX directly to those
owners therefore rejects aliases that Linux accepts.

The rule is established by pinned Linux
[entry_SYSCALL_64](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/entry_64.S)
and
[syscall_get_nr](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/syscall.h).
Exact Git and SHA-256 identities are retained in
[linux-reference.json](../validation/native-linux-syscall-request-20261208/linux-reference.json).

## Exact contract

`src/x86_linux_syscall_request.hepta` uses the original locked Core profile:
`(readbuf raw128, mutbuf request128, mutbuf unused0) -> u32`.
It checks all three lengths before touching contents. An invalid shape returns
1 without access; a valid shape copies the complete 128-byte raw capture,
replaces bytes 4 through 7 with the sign extension of bit 31, and returns 0.
Bytes 8 through 127 are preserved exactly.

| Original number | Signed normalized number |
| --- | ---: |
| `0x0000000100000011` | 17 |
| `0x8000000000000011` | 17 |
| `0x0000000180000000` | -2147483648 |
| `0x00000001ffffffff` | -1 |

The raw capture remains immutable. The writable request must be a separate,
stable, accessible 128-byte view disjoint from the raw input. The zero-length
third view is never accessed. This is an explicit external-view contract,
not a general ownership or alias proof.

The adapter does not implement syscall selection or file effects. Existing
sequential and positional providers retain their original source and strict
full-width input contract. Callers may give them the separate normalized
request after successful normalization.

## Actual native host qualification

The complete r1 host campaign finished with status **PASS** and exit code 0
after the execution environment recovered. Independent final readback checked
11 source inputs and 516 generated artifacts. The actual compiler-produced
object also matches the object hash recorded before the outage.

| Actual observation | Count |
| --- | ---: |
| Guarded normalizer calls | 692 |
| Successful shapes within that total | 650 |
| Rejected shapes within that total | 42 |
| Additional all-addresses-inaccessible shape refusals | 15 |
| Normally returning compiled incorrect implementations detected | 14 |
| Real Linux raw syscall comparisons | 78 |
| Normalized request comparisons with original native owners | 104 |
| Checks retaining the original strict owner contract | 104 |
| Native positive shared-OFD/R10 history steps | 8 |

The Linux reference executed on the recorded x86-64 host kernel 6.18.64. Raw
calls are explicitly restricted to low32 values 0, 1, 17, 18, 4095 and -1.
All use FD -1, null pointers, zero count and zero offset. No valid host
descriptor is used. These comparisons exercise number conversion and the
stated refusal results; they do not claim complete Linux I/O equivalence.

The native positive history separately checks sequential and positional
operations, shared OFD position, the R10 positional argument, sparse write,
the complete user window and the complete 9,024-byte state.

All native subjects and controls require two identical empty-PATH compiler
outputs, no undefined symbols or relocations, exact object-to-linked entry
offsets, and identical complete object/linked/loaded text. Worker crashes and
timeouts fail the campaign; they cannot count as successful control detection.
Final source, object, shared-library and archived-input hashes are reread.

## Evidence and reproduction

The [complete report](../validation/native-linux-syscall-request-20261208/qualified-report.json)
has SHA-256
`a80d0ac605935f24d3e8a16f3e37cc2c6607d0e96b6f8b2d5f2a76183315947f`.
All 517 original output files, including that report, are retained in
[host-r1-artifacts.tar.gz](../validation/native-linux-syscall-request-20261208/host-r1-artifacts.tar.gz),
with a complete per-file index and successful archive-member readback.

```sh
make test-linux-syscall-request \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  NATIVE_LINUX_SYSCALL_REQUEST_OUTPUT=build/linux-syscall-request-r2
```

The output directory must be new. The dedicated workflow reproduces the locked
Core compiler before invoking the same full host campaign. A queued CI run
does not replace the retained local execution evidence.

The HIA source SHA-256 is
`73b44c1cfcddfaef28729317ad451ff761adb9ff0cebe56ad377323bda85abed`.
Its object SHA-256 is
`016f3e8da698d3dfac709e9d8b1fd36080e6e8ddcecf4136c8a7b067bb312c3b`;
the native text contains 1,423 bytes.

This increment qualifies the separate adapter and bounded native host
composition. Adoption into the actual-exec guest is a subsequent task.
General faultable user memory, complete syscall argument semantics, concurrent
state ownership and whole Linux compatibility remain open. Full Linux
acceptance is **HOLD**.
