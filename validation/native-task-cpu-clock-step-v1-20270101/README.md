# HPET-to-CPU ordinary transaction: complete native evidence

The new HIA `native_task_cpu_clock_step_v1` executes through the complete
clock-domain, nanosecond-converter and CPU-interval objects. The four complete
objects retain seven exports, ten ABI records and three external relocations.

## Actual results

- 452 native bridge calls: 434 ordinary cases, 14 retained steps across two
  histories and four controlled post-store provider refusals.
- 448 production-graph calls plus four calls on explicitly controlled graphs.
- A 9,440-byte entry-inclusive complete graph bound, requiring 32,416 bytes
  under the unchanged 3x + 4096 stack policy, within 65,536 bytes.
- Full saved replay passes; all 15 saved-observation corruptions are refused.
- Saved modes perform zero new target calls and target shared-library loads.

Every nonzero provider result preserves public CPU128. The controlled
2^32 returns occur after the original successful private stores. Full input,
output and allocation guard bytes are retained for each call. Fractional
periods, stale packets, equal nanoseconds, raw-cycle/count reversal within
one floored nanosecond, every CPU phase, high-u64 time and revision exhaustion
are checked. Both histories start from explicitly **supplied CPU state
fixtures**; original provider initializer calls are zero.

## Original evidence and archive verification

`complete-originals.tar.xz` preserves the first failed build, successful r2
campaign, exact 85 source inputs, complete original objects and linked images,
raw observation journal, before/after loaded text, native admission receipts,
compiler bytes and qualification inputs, actual native/replay stdout/stderr,
saved-corruption results and the independent review script/report.

The first build stopped at a too-narrow alignment-NOP whitelist. The corrected
reader accepts canonical NOP sequences totalling at most 15 bytes while
binding every original linked text byte, relocation and padding byte. Its
failure report and old source snapshot remain in the archive.

`archive-members.json` binds every member's bytes, SHA256 and file mode.
The finished archive was reopened and every member compared with that
manifest. Original absolute paths are represented beneath `original/`;
report paths were retained unchanged. This is original-evidence readback,
not a claim of a new execution on another host.

The source and strict replay commands are documented in
`docs/native-task-cpu-clock-step-v1.md`. The independent review uses a
separate ELF parser and invokes the original locked stack analyzer; it
imports none of the new author, oracle, builder or observation reader.

This batch qualifies ordinary sample-to-CPU state composition. Live HPET
status transport, boot incarnation, physical ownership, trusted current
identity, real phase hooks, accounting publication, runtime adoption and
integrated guest evidence remain production requirements. It records no
hardware sample, guest execution, syscall adoption or full Linux acceptance.
