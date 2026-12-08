# Native status flags after actual file exec

The separate shared-OFD status-flags guest qualification passed its first
complete campaign. The positive static ELF is 3,698 bytes with 39 post-exec
syscall sites and 77 total raw syscall entries. The exact same ELF also
exits successfully after actual Linux file-backed exec; the Linux reference
and complete independent state model agree on final beta bytes
`5556575859474f2153007879` (`UVWXYGO!S\0xy`).

**Full Linux acceptance remains HOLD.** This checkpoint establishes the
bounded O_APPEND integration through the existing native router and private
staging transport. It does not establish general faultable user copy,
unrepresented mutable status flags or complete Linux behavior.

## Results

| Case | PC | Q35 | Meaning |
| --- | --- | --- | --- |
| Production workload | PASS | PASS | Actual post-exec shared flags, append write, restoration and independent OFD observations |
| `router-truncate-u64` | DETECTED | DETECTED | A returning router loses the upper result bits at phase 38 |
| `stage-out-half` | DETECTED | DETECTED | A returning staging owner fails to copy the first read's four user bytes at phase 46 |
| `skip-flag-publication` | DETECTED | DETECTED | Setter returns 0 at phase 62, but the next alias getter fails at phase 63 |
| `private-reply-probe` | REFUSED | REFUSED | Actual CPL3 private-tail read produces the exact expected hardware page fault |

Only the two production runs contribute to the positive totals: **154 raw
captures, 140 unified routes, 280 native staging calls and 560 immediate
P/I/R/O records**. The six detected returning-control runs and two private
access refusals retain their named outcomes. All ten executions include an
actual exec publication. The separate model/ELF/Linux preflight is retained
and receives no guest-run credit.

The production guest bundle contains 13 objects, 24 ABI records and
10 relocations, derived from the default 11-object router base. The new
status control retains all production objects and adds its own wrong
provider and router. The original guest profiles are unchanged.

## Complete retained evidence

`complete-evidence.tar.xz` contains **3,376 regular files**, totaling
**124,828,762 uncompressed bytes**. The archive is **4,253,088 bytes** and has
SHA-256:

```text
348823107ea3913949dfdc194385263a13db5979454c0920e73b9cdff1a347e2
```

Its namespaces preserve:

- `guest/`: every file in the completed qualification output, including
  both reports, the full derived workspace, all ten frame/stage/trace/log
  streams and process commands, positive/control images, original and
  derived fixtures, compiler input/output logs, objects, linked artifacts,
  sealed-admission receipts and full model snapshots.
- `preflight/`: the complete separate model/static-ELF/Linux preflight and
  its isolated workspace.
- `frozen-inputs/`: the exact 227 distinct original inputs from the top
  guest map and all recursively discovered nested-builder maps. All nine
  maps are retained, including both the unified provider builder and its
  nested I/O builder. Every nested-map input is also present in this
  campaign's top-level set; none is omitted on that assumption.
- `commands/`: the exact qualification invocation and original combined
  output, plus the preflight stdin program, invocation and observed-output
  receipt. The preflight stdout originally appeared in the execution tool;
  its preserved receipt explicitly records that provenance.
- `provenance/`: complete nested input maps, source-state identities,
  copied integration dependency hashes and patch, the packaging script and
  the independent archive verifier.

The local guest-test commit is `ef0df76`; the qualified checkout also held
seven copied integration dependencies awaiting their parent's publication.
Those precise bytes are frozen and identified explicitly. The local commit
alone is not represented as the complete tested integration source.

`complete-evidence-manifest.json.gz` records every archive member's original
path, byte count, SHA-256 and mode. The archive was read back, every member
was compared with its original bytes and mode, and every extracted file was
verified again. `archive-verification.json` preserves the independent
verifier's exact command, observed exit 0 and results. No guest test was
rerun for packaging, and the original evidence and source inputs remained
unchanged.

`final-report.json.gz` is the exact complete final report, including the
positive runs, controls, Linux history, source/tool readbacks and complete
state-observation results. `summary.json` records the named outcomes,
commands, identities and archive verification without adding controls or
preflight to the positive counts.

## Verify or reproduce

From the repository root, verify every archived byte, hash and mode:

```sh
python3 -I -S -B validation/native-vfs-status-flags-guest-20261208/verify-evidence.py
```

Add `--extract /absolute/new/directory` to verify a fresh extraction. The
optional `--originals` additionally compares against the recorded original
paths and is intended for the original qualification workspace.

The archive identifies external compiler and execution tools by validated
hashes; it does not bundle their installations. The exact executed command
is recorded in `summary.json` and `commands/qualification.json` inside the
archive. The portable reproduction target and detailed scope are documented
in [native-vfs-status-flags-guest.md](../../docs/native-vfs-status-flags-guest.md).
