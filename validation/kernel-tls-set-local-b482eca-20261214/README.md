# Isolated kernel-TLS producer and normal SET: local PASS

Exact source: `b482eca90df6c7e57394aba72aaa9a9b0920b3a2`.
The three actual stages have separate original reports and execution records.
The two earlier failed attempts remain unchanged in
`../kernel-tls-original-failures-20261214/`; they are not reclassified as passes.

## Producer

The complete new producer qualification passed from21:16:47.177 to21:16:58.713
UTC on2026-12-14. Four successive native compilers are byte-identical:
928263 bytes, SHA256
`ced6970f6a1b21a1191015a9df66bce0d00f576bb4e91464e59b535fac0e3dea`.
The unchanged limits admit144 functions/2023 blocks/10579 operations. The
192/2048/11000/16000 limits, 2MiB workspace and 1MiB source/output cap stay fixed.

All37 original privileged operation/selector objects and27 original typed
objects are preserved in full. All35 old kernel-header cases match the qualified
predecessor's actual refusal2 with empty output; none is advertised as an accepted
old-header case. The new profile executes27 ordinary subjects/745 normal calls,
checks23 new source refusals plus the two old-producer/new-header refusals, and
retains the seven predecessor typed refusals. The two new clear-operation objects
are only compiled/decoded/linked and never loaded into the host. This stage has
zero privileged subject calls and zero guest boots.

## Original SET object

Two native compiles from21:19:16.975 to21:19:20.662 UTC produced identical10496-byte
objects with SHA256
`5003864fe6c4543e10da670a7b4826e27715aa6dc7ca2a0934336ab3c4d0b75a`.
Original9387-byte text has SHA256
`764f42edf457f43b72b23b9bebb084b1436fb5b1e499c41d85609b558af3ebd0`.
The object has one contract8/effect62 export, no imports/relocations and352 bytes
of complete `.hia.ktls` metadata. It is not admitted as a mixed-profile ordinary
link graph. Measured export stack4920 plus caller return requires18880/65536
bytes under the unchanged3x plus4096 reserve rule. This stage executes no subject.

## Actual normal PC/Q35 observation

From21:20:16.786 to21:20:25.864 UTC, two normal boots perform256 actual HIA calls:
80 APPLIED and176 precommit refusals. Applied calls include40 SET_FS,40 SET_GS,
64 selected-zero and16 legal selected-data16 clears. The unselected data16
selector survives40 applications. There are44 changed bases,36 unchanged-base
applications and32 repeated applications on the same allocations.

All176 refusals preserve the complete old APPLIED receipt, while the current
nonzero result authorizes zero calls. Refusals comprise80 shape,64 stale tuple,
16 exclusive-limit and16 option cases. The independent capture compares512
hardware states,114688 backing bytes and65536 guard bytes. It retains full
original object text before and after both boots, exact public ABI transport,
and complete ELF64/ELF32 load/metadata binding. The full fixture requires
19024/65536 stack bytes; no fixed budget or multiplier changes.

Only legal selectors0/0x10 and fully allocated memory are used, at CPL0 with
active kernel GS and IF/DF clear. There are no host-privileged calls, deliberate
faults, protected-page probes or modified-instruction executions. Source-admitted
WRMSR/selector-clear counts are not direct instruction-execution traces.

## Complete retained evidence

The producer retains1569 files (1567 inventory entries), native build42 (40),
and normal run56 (54). Their source sets contain207,27 and31 inputs respectively;
the union is222 exact project/upstream Git blobs, checked in `source-binding.json`.
The complete archive includes all1667 stage files, nine original execution files,
two original compiler binaries, the QEMU invoker and source custody record:
1680 retained files/1681 members/22438629 uncompressed bytes.

Archive1079976 bytes, SHA256
`551ae5e695579cb8785466e655f09e72460f49c47cdffe987510b53e4b34d702`.
Every member byte and mode was reread. Reports and full member inventory are also
retained as deterministic gzip. The pinned emulator and host tool identities
remain in the original reports; this evidence archive does not bundle all host
system tools. Packaging runs no compiler or subject and starts no new guest.

Independent CI remains a separate pending qualification. This local result does
not establish default syscall158, task/cache commit, immutable plan consumption,
GET copyout, asynchronous/NMI/migration authority, interrupted-write recovery,
atomic receipt publication, arbitrary selectors or complete Linux TLS semantics.
All17 whole-system gates,422 x86 obligations and347 source-family obligations
remain pending. `full_hia_rewrite_complete=false`; full Linux acceptance **HOLD**.
