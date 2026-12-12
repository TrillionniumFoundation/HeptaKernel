# Native PIC default-runtime checkpoint

This checkpoint replaces the two inline default-boot PIC mask writes with
the original native HIA mask owner. The parent commit is
`cebd90312612dd02448da7782a419408379a93ce`. Complete Linux acceptance remains
**HOLD**; no whole-system gate, syscall-table obligation or source family is
closed by these bounded tests.

The runtime has 49 native objects (32 ordinary, eight boot, nine privileged)
and nineteen external native call sites. Its ELF32 image SHA-256 is
`904afd46c376c64a8d2125325fb3d932160e5445bb1e21ec38664225314e92f0`.
Both linked image forms bind complete native text and the exact PIC call,
call counter, result store and full-width nonzero-result stop guard.

| Campaign | Observed result |
| --- | --- |
| Default disk runtime | 12 PC/Q35 boots; 308 returning syscalls |
| Process runtime | 6 PC/Q35 boots; 150 syscalls, 144 returns, 54 fstat calls |
| CR3 caller refusal | 4 PC/Q35 boots; all 49 native objects unchanged; PIC call count zero |
| Independent PIC readback | 16 admitted runtime/process boots; actual master and slave IMRs both `ff` |
| Standalone PIC owner | 6 boots: 2 production, 4 compiled controls; 42 production calls |
| Same-root CR3 owner | 20 boots with real stale-TLB observations and compiled write-omission controls |
| PIC observer regression | 8 groups, including all 510 non-`ff` master/slave values |

The standalone PIC and CR3 runners verify the pinned QEMU 10.0.13 ELF hash
and record its local invoker separately. The raw runtime HMP PIC snapshot
is captured before parsing, and its mask observation is independent of the
native return value. Pending/in-service IRQ fields are retained but are not
claimed to remain frozen. Read-only media was not rerun at this checkpoint;
no remote CI conclusion or physical-hardware result is claimed.

`evidence.tar.xz` contains all 5,912 retained files from the runtime build,
default guest, process guest, CR3 refusal, standalone PIC and pinned CR3
campaigns. `artifact-index.json.gz` indexes each member's original path,
size and SHA-256. Every archive member was read back and checked against
that index. `summary.json` records the capsule identity and measured totals;
`pic-observer.stdout` and `pic-observer.stderr` preserve the regression run.

Archive SHA-256:
`ff3f8a9ce49e822fb37dc0980e70ef0ba9edce8535af6cea83a230d482445165`.
