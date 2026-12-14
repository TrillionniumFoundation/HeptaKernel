# Actual normal CPL0 TLS snapshot qualification

Exact executed source: `986e95470059db2b3d7881a102ca8a3645d69bc2`.
The original 2,878-byte HIA source was compiled twice with an empty PATH.
Both complete objects are 2,936 bytes, SHA-256
`5f64b0c3d229a35bcdf570f6c0234451af0b9ebea0cf318dea1819b35acb1eb1`.
The entire 1,836-byte text and 352-byte contract7 metadata are bound.

## Actual observations

Two QEMU 10.0.13 boots, one PC and one Q35, pass **128 original HIA entries**:
**32 successful snapshots and 96 normal shape refusals**. All declared extents
lie within a live 64-byte root backing. An independent assembly oracle observes
FS_BASE, inactive-user GS base, distinct active-kernel GS base, visible FS/GS
selectors, RFLAGS, CS and RSP before and after every entry. All six SysV
callee-saved registers are compared.

Complete replay checks 256 hardware states, 16 repeated successful calls on the
same allocation, 16,384 root bytes and 16,384 guard bytes. Valid selectors
include zero and 0x10. Both whole-text observations from each guest match the
original HIA object. No instruction is patched or rewritten.

The original analyzer covers the entire synchronous fixture graph. The component
requires 10,240 bytes including reserve; the complete fixture requires
**10,384/65,536 bytes** under the unchanged threefold plus 4,096-byte rule.

## Original artifacts

- [Normal report](report.json) and [artifact inventory](artifacts.json).
- [Native report](native-report.json) and [native inventory](native-artifacts.json).
- [Exact Git binding](source-binding.json): all 21 source inputs match the
  executed source and the worktree is clean.
- [Archive manifest](archive-manifest.json), [readback](archive-readback.json)
  and [complete archive](complete-evidence.tar.xz).

The archive contains 80 original files plus its manifest: both full campaign
directories, original objects/images, all compiler input/output, both guest
streams, captured sources, reports, command logs, source binding and the
qualified 912,902-byte native producer. Every member matches its original
file. The 264,384-byte archive has SHA-256
`5854e87b9a642bd100070d07c65763ce2afe9ed33fc9aa18aa5d9eb003c1248b`.
GNU tools, emulator and system-library binaries are external identities;
this is not a package of the entire host environment.

This run uses the later builder with complete scope/artifact-set checks; it
does not reuse the earlier 9a2 native report. The subsequent CI-source commit
`6fa21c3d97d68b1a12b87ea4cf4075b5b88cf823` has a separate source closure
and requires its own actual receipt. Design documents remain authored source
inputs; this evidence does not silently change their historical hashes.

## Scope retained

These are normal single-BSP CPL0 observations with caller-established kernel-GS
meaning and fully allocated memory. IF and DF stay zero. Their refusal branch
is not qualified. The assembly fixture installs register configurations;
no HIA selector-write primitive or complete arch_prctl SET is inferred.

There are zero host subject calls, deliberate fault probes, invalid/protected
memory probes, modified-image executions or additional calls during replay and
archiving. General task identity, NMI/migration interference, atomic publication,
mixed-profile linking, default syscall158 and production runtime integration
remain unqualified. Full Linux acceptance remains **HOLD**.
