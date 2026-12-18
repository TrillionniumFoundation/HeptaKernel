# Runtime97 import preparation: integrated source

This source connects the HIA import-preparation owner to the production image
builder, image-binding checks, shared qualification reader and12 workflow
profiles. The fresh complete runtime97 workflow remains to run.

The inherited runtime96 source is `f0665c86b066403a75f33e584107eb8c087aa03b`.
The original component source is `f1aee20bebcd18a359fb4d17822a8b9f1fd98ed9`.
The source manifest identifies58 changed files and all retained source hashes.
Main `f8ce0c5735ae205ab2dbed322b23fd831409a915` evidence is preserved.

## Implemented behavior

A512-byte mutable runtime view is checked at full64-bit width before access.
The ordinary HIA owner publishes phase4 at byte16 and wraps the import counter
at byte56, preserving496 other bytes. Malformed lengths return full-u64 -22
without writes. It has no imports or privileged/device/filesystem operations.

Production order remains snapshot, full-u64 snapshot-status guard, owner,
full-u64 owner-status guard, unchanged ext2 import. Snapshot refusal never
enters the owner; import refusal retains the published phase and count.
No phase3 or zero-counter precondition is introduced.

## Actual results

| Layer | Result | Execution scope |
| --- | --- | --- |
| Component | PASS:616 calls,608 successes,8 shape refusals | Original unchanged owner |
| Production transport | PASS:576 attempts,128 actual owner entries,448 upstream refusals | Exact35-byte production fragment,26-byte owner span; original snapshot/import providers not invoked in host fixture |
| Pure saved-data readback | PASS:545 identities,170 source inputs,188 artifacts,576 saved observations | Zero new native/guest executions |
| Bounded static | PASS:ELF64/ELF32,10 original objects,26 assembly CALL sites,18 rejected controls | Six custody/twelve physical controls;zero HIA compiler invocations and zero native/guest/privileged executions |

Original component and failed setup evidence remains in the adjacent
[component publication](../native-disk-init-import-prepare-component-20261218/README.md).
Transport job `1a2893b64a4-774e-55a7` and pure-readback job
`1a2893cdcc4-774e-55b8` both have authoritative succeeded/exit0 and complete,
durable output. The original six raw tool records retain all logs and report
hashes. Root independently checked both terminals and the qualified helper.

Static job `1a2894ed49c-774e-56b0` likewise passed with complete/durable
stdout6788 bytes and stderr0. Its report, receipt, terminal, exact checker and
runner, backend handoff and root readback are retained. All31 backend sources
and167 component inputs stayed unchanged. Bootcall metadata remains
three blocks/2656 bytes/eight records/five calls, at fixture indices5,6,7.
The production97-object indices91,92,93 were not tested by that fixture.
Its external stubs are explicitly unexecuted.

Static attempts `1a2893fc672-774e-55d3` and `1a28949e066-774e-5668`
remain historically UNKNOWN. Their original requests were future-fenced,
their exact units later observed inactive in both scopes, and neither request
replayed. Complete histories are retained with zero qualification credit.

The unchanged2454-byte owner text has SHA-256
`b4cea3c737f202a3db938a196f0c114921e5a2256da977ec38eb6057b758b466`.
Its standalone1960-byte bound plus8-byte CALL requires10000/65536 bytes
under the existing3x+4096 policy. Full-image stack proofs remain separate.

Original remote object/ELF archives and complete transport-report export are
tracked separately. This source publication preserves original identity and
terminal evidence and does not replace raw artifacts with a reconstructed run.

## Full-runtime gates

The original focused workflow requires97 objects,26 CALL sites,the unchanged12
compiler profiles,four stack proofs,and25 Make targets plus aggregate and
observer campaigns:27 campaigns and42 guest boots. These are requirements,
not observed executions at this source. The full current-image82-target
runtime matrix follows. Historical95/96 and older82-target results retain
their own source identities. Complete Linux acceptance remains HOLD.
