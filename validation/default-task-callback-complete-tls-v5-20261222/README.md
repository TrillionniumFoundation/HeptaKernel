# COMPLETE v5: original NONBLOCK boundary qualification

The additive COMPLETE-only HIA owner passes its post-reset native, host and
actual original-NONBLOCK boundary qualification. The original NONBLOCK end
owner returns the bridge result on success, including 16 for exit cleanup.
V5 preserves that value and compares it with the canonical bridge result.
The earlier V4 COMPLETE zero-only integration assumption is superseded;
the complete V4 source/ABI, RETURN and all older evidence remain unchanged.

| Qualified domain | Result |
| --- | --- |
| New COMPLETE native R2 | Five whole objects; four retained original providers; 31 ABI records, seven calls, 24 export stack checks |
| Original NONBLOCK native R2 | One whole original object; two exports/ABI records; no external call |
| COMPLETE host R3 | 2,815 actual native calls: 626 accepted, 2,189 refused; 13 complete roots and guards per call |
| Actual original NONBLOCK boundary R2 | 16 begin + 16 end + 16 COMPLETE + eight false-zero exit refusal calls = 56 actual calls |
| Independent saved review | Every saved call/root/guard, complete native text/metadata, original provider preservation and nine mutation refusals PASS |
| Reproduction gates | Source guard, sequential `-j8` dry-run, fresh remote Make dry-run and complete original saved verifiers PASS |

Host comparisons cover 41,842,160 backing bytes and 4,684,160 guard bytes.
The boundary campaign compares 7,722,624 backing bytes and 107,520 guard bytes.
The actual NONBLOCK end scalar is passed into each COMPLETE receipt: zero for
eight delegated scenarios and 16 for eight exit scenarios. Substituting zero
in each exit scenario refuses with full-width `-71` before writes.

There are six successful post-reset compiler invocations: two identical new
COMPLETE subject compiles, two identical original NONBLOCK subject compiles,
and one admission-gate compile for each native build. The native reports'
subject-only counters exclude their gates. Existing retained provider builds
are not credited again. Saved replay, independent review and delivery gates
add zero compiler, subject or guest executions.

The COMPLETE native requirement is 55,888 bytes within a fixed 65,536-byte
standalone stack allowance. Original NONBLOCK requires 23,680 bytes. These
standalone checks do not establish the future integrated callback stack.

## Files and exact raw retention

- [summary.json](summary.json) records report identities, counts, preserved
  provider identities, compiler scopes and remaining integration.
- [source-manifest.json](source-manifest.json) records the 317-input union,
  totaling 7,458,914 exact bytes, and separates new delivery files from the
  original report domains.
- [delivery-verification.json](delivery-verification.json) records Make/source
  checks and the fresh-main prepublication merge gate.
- [archive-members.json](archive-members.json) maps every archive member to
  its exact original path, size, mode and SHA-256.
- [archive-readback.json](archive-readback.json) records complete lossless
  member-by-member readback, with no missing or unexpected members.
- [native-host-raw.tar.xz](native-host-raw.tar.xz) contains all selected raw
  artifacts, reports, frozen inputs, command logs and reviews.

The archive contains **1,833 files / 56,530,725 uncompressed file bytes** and
is **7,381,400 bytes** compressed. Its SHA-256 is:

```text
8a3d7e3b4ac42fe1d4402a82e85e63a0661c247f5f043fb5d54fc285171e66dd
```

| Archive prefix | Complete retained scope |
| --- | --- |
| `native-complete/` | New native R2 report, objects, two compiler outputs, admission gate, complete linked library, sources and link logs |
| `native-nonblock/` | Original NONBLOCK R2 report, whole native object, two outputs, gate, complete library and all frozen inputs |
| `host/` | Formal host R3 report, full compressed native-call log, seed and all frozen sources |
| `nonblock-boundary/` | Formal actual boundary R2 report, all original begin/end and COMPLETE observations, seed and frozen sources |
| `prerequisites/tls-authority-pit-v3/` | Complete qualified original four-provider native report directory, copied unchanged |
| `toolchain/` | All eight exact core/Disjoint compiler recovery files, preserving their modes |
| `recovery/` | Original exact compiler capsule, durable host/boundary capsules, recovery/member manifests and available post-reset command logs |
| `frozen-inputs/` | Entire 317-file union verified against the original reports |
| `reviews/` | Complete independent review, scripts, raw output and historical reviewer-only import diagnostic |
| `delivery/` | Packaging script, new Make/doc source, original/candidate documentation/Make bytes, pinned remote includes and exact Make command logs |

The independent review report at `reviews/independent-report.json` is 20,032
bytes with SHA-256
`ef3ad3817c18d0700dba232c4d04f73c00494034b33dcc2f4f57fe8ef16db4bd`.
It independently reverses the new derivation to recover the exact original
V4 COMPLETE body, preserves the original RETURN body and binds the whole
retained object graph. Its nine saved-data controls cover truncated statuses,
false-zero acceptance, rollback of a failed wake, guards, linked text, linked
ABI metadata, object order and the original NONBLOCK object.

The archived whole-Make dry-run used its recorded exact remote base. Main
advanced concurrently; the publication candidate appends the same include to
fresh remote contents and is checked separately in
`delivery-verification.json`. Neither operation rebinds the original native,
host or boundary evidence.

## Lost earlier attempts and replay

An executor reset removed pre-reset temporary native/host outputs. An earlier
host attempt reached the planned calls but was killed during saved replay
before a successful report. Those unavailable bytes are not represented as
retained raw evidence and receive no qualification or execution credit here.
The published evidence is exclusively the successful post-reset report set.

The host replay retains only rows that a later `previous` edge needs. It still
checks every saved row, full before/after roots and guards, and all global
allocation ranges. This bounds replay memory without reducing the checked
behavior. The successful complete host and boundary raw directories are both
included, in addition to their durable recovery capsules.

Saved reports retain absolute paths. Use `archive-members.json` to restore
their exact layout in an isolated environment and use the frozen input copies
as the source checkout. Do not edit report paths or hashes. Reproduction and
individual Make targets are documented in
[the component guide](../../docs/native-default-task-callback-complete-tls-v5.md).

## Acceptance scope

This evidence executes ordinary native HIA and the original NONBLOCK owner.
Full bridge, original FD/OFD cleanup and TLS completion are supplied in the
boundary fixture; actual full-bridge/FD-cleanup/privileged-TLS/guest counts are
all zero. Receipt validation does not authenticate those operations' origin
or their physical task ownership.

A future fixed wrapper must execute the complete original six-word bridge,
retain its actual process record and TLS/NONBLOCK results, bind physical task
roots and selected runtimes, then qualify RETURN and the full integrated
callback/IRQ stack. Default runtime 101 is unchanged and full Linux acceptance
remains `HOLD`.
