# Native page recycling v1: retained actual execution

The full campaign is retained in `native-page-recycle-v1-evidence.zip`:

- Archive: **126,063 bytes**, SHA-256
  `8f12465935be75d35d91df3287bbc6ebd40e6dbfaf498500878f5927f25efef2`.
- Exactly **76 unique members**. `archive-manifest.json` lists the byte length
  and SHA-256 of every other member.
- Actual campaign report: `build/report.json`, also exposed as `report.json`
  beside this README. SHA-256
  `ca3b00f0bcb9511facbf6ec65352f2e10b064f0b2f88481124efe953e022ac5c`.
- Actual native text: **6,636 bytes**, SHA-256
  `ddbe56f128f464b5646db1610afe202a4be1573e67d988a20bf144551e8b2e13`.
- Actual positive guest image: **13,600 bytes**, SHA-256
  `d3e10e0ce0a2c61999b23287bc89743bd4bb877bdb5a7c59323fc50a5ef90786`.

## Observed results

| Candidate | PC exit / serial | Q35 exit / serial | Interpretation |
| --- | --- | --- | --- |
| Native | `33 / P` | `33 / P` | All independent physical observer assertions passed |
| Scrub no-op | `35 / F` | `35 / F` | Incorrect native source detected |
| Re-publish old generation | `35 / F` | `35 / F` | Incorrect native source detected |
| Reclaim live-owned page | `35 / F` | `35 / F` | Incorrect native source detected |

The campaign has eight actual compiler executions and eight actual guest boots:
two successful native boots and six deliberate negative controls. Both positive
boots perform two recycle transitions on the same physical page and an actual
claim/write/reuse between them. Full-word observations cover every page word,
all untouched arena bytes and all untouched ledger entries.

`source-controls.stderr` records all ten independent source/report control
methods passing under `python3 -I -S -B`. The fault controls include every one
of the 512 possible scrub-word CAS conflicts. These are synthetic controls and
add no native or guest execution credit.

`saved-replay.stdout` records the separate-process report replay under
`python3 -I -S -B`: PASS, eight retained boots, zero new boots. The source,
normalized input, exact normalization inverse, both native objects per
candidate, linked guests and raw process stdout/stderr are all retained.
The archived current HIA source, runner and control-test file were checked byte
for byte against the committed files after transfer, and all 76 archive members
were independently checked against their census.

## Reproduction and scope

See [the implementation contract](../../docs/native-x86-page-recycle-v1.md)
for full lifecycle semantics and commands. Fresh execution requires the pinned
kernel compiler's existing qualification and the captured QEMU 10.0.13 runtime.
Their exact identities and the external tool receipts are retained in the report;
the large existing compiler and emulator capsules are not duplicated here.

The archive preserves original absolute execution receipts. On the original
host, the saved runner can verify the report directly. On another host, use the
source and the documented locked prerequisites to run a fresh campaign in a
new directory. Do not rewrite an old report's paths and count it as a new run.
Archive inspection or saved replay adds zero executions.

The admitted page belongs to a dedicated, physically disjoint allocator arena.
The caller supplies a quiescent one-BSP context, exclusive page ownership and
absence of outstanding CPU/DMA/NMI references. The code checks IF=0, CPU/root
binding, exact page geometry, retired ownership, complete scrubbing and the next
generation publication. General reachability discovery, an SMP grace period,
production lifecycle integration and reclamation of the earlier v5 task stacks
remain open. No default runtime is changed.
