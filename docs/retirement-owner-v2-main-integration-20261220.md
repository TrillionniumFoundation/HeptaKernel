# Owner-v2 retirement integration — 2026-12-20

## Additive integration

Integration candidate `9a8eac1a96b0b092362e0d26f770f189b6423386` joins main `63a0859c37fa9f463363284a5dfbea86e35cdbe0` with
`035059512a46571589d516beb30febb38feb43af`. All 175 source, support and evidence
files absent from main are imported with their original Git blob identities.
Every pre-existing main file remains unchanged in that candidate. Its subsequent
main publication adds a README summary and corrects this integration note;
all 250 qualified source inputs and all 175 imported blobs stay identical.

Owner v2 splits metadata checks and subsequent scans into sequential functions.
An independent complete forward/inverse text projection recovered v1 exactly:
30 original functions are unchanged; the two split functions retain all
original instructions, loans, refusals and ordering. V1 and all original locks,
providers, gates and capacity rules remain present.

| Retirement export | Original required bytes | Qualified v2 required bytes | Capacity remaining |
| --- | ---: | ---: | ---: |
| Check | 70,336 | 63,568 | 1,968 |
| Prepare | 70,576 | 63,808 | 1,728 |
| Validate | 70,576 | 63,808 | 1,728 |

The original seven-object, 20-record, seven-relocation, 14-export graph keeps
`3 * (C + 8) + 4096 <= 65536`. These measured bounds belong to the original
native artifacts. This integration performed source comparisons and reversible
text projection; it made zero compiler, native-subject or guest calls.

## Complete source custody

The retirement campaign at `b9ba901bedd10af6bb16a160f890a91eb9500f7b` has 246
source paths. The standalone owner campaign at
`a045d1a659530258b98d0b2c1492f76419e46d9a` has 225. Their complete union is 250:
223 already byte-identical on main and 27 absent. There are zero conflicting
source identities. Three CI files bring source/support additions to 30; 145
evidence files bring the full import to 175 files and 10,598,908 bytes.

The [manifest](../compatibility/retirement-owner-v2-main-integration-20261220.json)
contains all imported blobs, all 250 qualified source identities, both immutable
source candidates and the new source-only review. The
[read-only checker](../tools/check_retirement_owner_v2_integration.py) verifies
every imported byte, both archived closures and the complete current union:

```sh
python3 -I -S -B tools/check_retirement_owner_v2_integration.py
```

This checker never loads a native library. Its new Python entry has not been
executed in the hosted connector session. The integration tree identities and
owner-source projection were checked directly with hosted JavaScript.

The original [owner and stack evidence](../validation/owner-v2-retirement-stack-20261219/README.md)
records 2,381 owner calls. The
[retirement evidence](../validation/retirement-owner-v2-behavior-20261219/README.md)
records 18,849 retirement calls plus an independent saved replay. The original
retirement job remains failed: its final separate replay hit EDQUOT after the
host and internal replay succeeded. The later saved replay is a separate
success with zero additional subject calls. All original failures are retained.
The five original journal payloads total 298,544,194 bytes and remain at their
recorded remote locations; their identities and reported replay are preserved,
but those payloads are not imported or newly replayed here.

## Fresh workflow

The [original workflow](../.github/workflows/native-default-task-workspace-retirement-owner-v2-behavior.yml),
[runner](../tools/run_retirement_owner_v2_ci.py), and
[CI contract](native-default-task-workspace-retirement-owner-v2-ci.md) are
byte-identical imports. The integration branch is
`codex/hia-owner-v2-ci-main-integration-20261220`, matching its existing
`codex/hia-owner-v2-ci-*` push filter.

The 45-minute job retains producer commits
`f33d8da316de8fdf27b504371f1a5310997ff548` and
`565ee9bb13c06e6aaf748611747617379b76c4c2`, five bootstraps, complete source
freeze/readback, 44 subject compilations, eight native gates, all-export stack
checks, all 18,849 calls and independent saved replay. Run [50617949873](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50617949873)
was queued at the exact integration candidate. Queueing a run does not qualify
its source.

## Later runtime composition

Runtime99 source `afbb52f930511e4610069fdd5de1beb42844a553` has boot blob
`7f2cbc26af44e33a7a0e8a3ed314e70b47ce3755` (24,065 bytes); these qualified
closures bind `4633aec69979a26169df253ffceddad991c1f3f3` (22,996 bytes).
Direct comparison found their complete data-section-through-EOF tails and
every .set/.equ/.equiv definition identical. Executable transport differs.

Boot identity is a mandatory mapping source/layout input, so the original
workflow refuses the later source. A combined revision needs an explicit
versioned compatibility binding retaining both full pins, complete tail and
constant equality, original source/object controls, and fresh comparison of both ELF64
relocatable objects: data bytes, relocation targets/addends, absolute and
data/BSS symbols, stack boundaries, section sizes and alignment. It then needs fresh
full graph/host qualification and the runtime build, four stack proofs and
guest matrix. Old receipts must retain their original source.

Ordinary metadata/proposal behavior and standalone stack fit are the qualified
components. Physical ownership, live leases, hardware alias retirement, zeroing,
current-task authority, activation, resident fit and whole-image stacks remain
separate work. Runtime qualification remains false; full Linux acceptance is
HOLD.
