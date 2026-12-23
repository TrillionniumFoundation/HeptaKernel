# Native HIA ktime unit conversions — 2026-12-23

This campaign qualifies the two existing supplied-value `ktime_to_us` and
`ktime_to_ms` HIA exports after correcting their v1 source serialization.
It runs ordinary host machine code and preserves an execution-free replay.
Clock acquisition, syscalls, kernel timekeeping, timer delivery, guest
execution and default-runtime adoption remain separate integration work.

## Observed results

| Stage | Retained result |
| --- | --- |
| Original and corrected wires | Original e8b9bae6 bytes: compiler exit 2 and empty stdout/stderr. Removing exactly three empty lines: exit 0 and the exact final 4,792-byte ELF. Every nonempty line is unchanged. |
| Final ordinary build | Two identical subject compilations, two ABI records, zero imports/relocations, one unchanged Core admission gate call. No subject load during static admission. |
| Complete standalone stack | 10,288 bytes per export under the unchanged 65,536-byte capacity and `3 * (body + 8) + 4096` policy. |
| Actual native calls | 1,922: 961 per export. Every complete raw input and result word matches the independent corpus. |
| Saved replay | 1,922 observations; zero new compiler, decoder, library load or subject call. |
| Original Linux C | 1,922 matched results from exact pinned function/typedef/constant bytes; UBSan enabled, no diagnostic. |
| Logged source entry | 8 model tests, 11 source/inverse controls and 7 native observer controls pass. |

The result `0xffffffffffffffff` remains signed time data, not errno. Both
conversions truncate toward zero, including for S64_MIN. The native adapter
preserves all 1,922 original case IDs and 961 distinct raw input words; scalar
cases are not counted a second time as another alignment campaign.

## Original-C boundary

The reference compiles exact byte slices from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`: the selected 64-bit `ktime_divns`,
both original wrappers, three typedefs and both constants. Static assertions
check LP64 representation. A local guard aborts if `WARN_ON` becomes true;
the wrappers use positive constant divisors. This checks the exact selected
function semantics, not Linux warning instrumentation, a complete Linux
header-build closure, or live syscalls.

## Complete retained files

The 3,629,024-byte archive contains 389 files totaling
29,323,735 uncompressed bytes. It retains every final native build,
observation and replay file, both compiler wire diagnostics, the logged Make
entry and C-reference streams, all 106 combined frozen project
inputs, and all 43 restored Core/Views/Disjoint tool files.
The decoder and actual Python executable are retained as host-tool identities;
no complete host C/Python shared-library closure is claimed.

`manifest.json` records each member's original path, complete size, SHA-256 and
mode. `readback.json` records comparison of every archive member with the
complete original bytes and mode. Archive SHA-256:

```text
ac2fd2ab4381471df5c0dd54b8653d71e17b521101c16ca7dfae14bd4336ae30
```

The adjacent build, native, replay, Linux-reference and wire-regression reports
are exact copies. `summary.json` separates native calls, reference calls,
compilation and the deliberately refused wire diagnostic. Repeated checks
are not added to the reported native total.

## Recovery and integration

An executor restart removed the first temporary checkout and raw evidence.
The source fix was recovered and published first. All results counted here
were executed again in the new persistent workspace; only these complete
post-restart originals are archived. Lost earlier outputs add no calls.

The `ktime` CI matrix entry and Make targets are documented in
[the component guide](../../docs/native-linux-ktime-units-v1.md). These are
local results, not a claim that GitHub Actions has completed. No whole-Linux
gate, syscall or source-family obligation is promoted. Acceptance remains HOLD.
