# Independent HPET handoff brackets

This candidate defines an independently owned observation interval named
`handoff_bracket_ns`. It does not write the existing CPU owner's `user_ns` or
`system_ns` fields. The intended hardware interval begins with the original
HPET provider's sample before the complete HIA IRET entry and ends with its
sample in the complete HIA SYSCALL Capture callback. That interval includes
transport work around the privilege transitions and does not establish
instruction-exact CPL3 residence time.

This batch contains the ordinary owner, independent integer oracle, complete
object build checks, controlled full-width provider returns and CI campaign.
At source publication, native and guest outcomes are pending. The initial CI
stage reports zero guests and zero hardware samples. A complete, separately
bound IRET/Capture/return guest campaign remains required for boundary credit.

## Ordinary owner and transaction

| Export | Read-only roots | Mutable workspace |
| --- | --- | --- |
| `native_task_hpet_handoff_bracket_init_v1` | 24-byte config; 128-byte domain/sample seed | 512 bytes |
| `native_task_hpet_handoff_bracket_pair_v1` | 64-byte domain; 160-byte control/two-sample packet | 512 bytes |

Initialization requires an entirely zero canonical owner, a valid task identity
and original sample number one. It calls the complete original clock-domain
bridge and original epoch converter. It stores full task/clock incarnations,
sample number, cycles and converted nanoseconds at revision one.

A pair validates the complete canonical owner and full-width identity/revision,
then copies all 128 owner bytes into a private trial. Both samples pass through
the complete original clock-domain bridge. The start sample number must exceed
the previous accepted end, and this end must exceed this start. Sequence gaps
are allowed. Cycles and absolute floor nanoseconds must be nondecreasing across
the previous accepted end and both new endpoints. Equal cycles and zero-width
intervals are lawful.

Only after both conversions, chronology/sequence checks and capacity checks
succeed does the caller update the private owner and copy the complete trial
into canonical storage. Every nonzero return preserves all canonical bytes,
including identities, revision, samples and accumulated values. Private scratch
may change. A second-conversion failure can be retried against the same public
revision; no canonical generation is consumed and later rolled back.

| Workspace bytes | Meaning |
| --- | --- |
| 0–127 | Canonical owner |
| 128–255 | Complete private owner trial |
| 256–383 | First original clock workspace |
| 384–511 | Second original clock workspace |

The sixteen little-endian owner words are magic, version, task ID, task
incarnation, revision, clock incarnation, bracket count, last start/end sample
numbers, last start/end cycles, last start/end nanoseconds, last width, total
bracket nanoseconds and a zero reserved word. Revision equals bracket count
plus one. The latest interval is nondecreasing and its width equals the
endpoint difference; total is at least that width. A zero-count owner retains
sample one at both endpoints and zero width/total. A later owner has a start
sample above one and an end sample above its start.

The published width is the difference of the original absolute floor-nanosecond
conversions. Sub-nanosecond remainders remain in the original private clock
workspaces. It is not a direct measurement of pure CPL3 instructions or an
independently authenticated elapsed-time claim.

## Ownership and refusal rules

The caller provides resident, disjoint roots and excludes observers for the
entire call, including the final bytewise copy. This ordinary transaction does
not promise a single atomic hardware publication or rollback for faults during
that copy. It does not issue or authenticate task/clock incarnations.

Hardware acquisition remains a separate external effect. An ordinary refusal
does not roll back the HPET provider, sample counter or device configuration.
The hardware fixture must bind actual sample instructions, their order, the
same counter configuration, the real Capture frame and the task owner.
Supplied ordinary values alone cannot establish those facts.

Local statuses are 256 (shape), 257 (initial config), 258 (nonempty initial
owner), 259 (invalid owner), 260 (identity/revision), 261 (sequence/chronology),
262 (revision/total capacity) and 264 (noninitial seed). Original clock nonzero
returns are forwarded at full 64-bit width. Only full-width zero is accepted.

## Prepared native campaign

The builder twice compiles five complete source/object pairs: the handoff
owner, original converter, original clock domain and two controlled complete
clock domains. The controls preserve original validation, conversion and
publication. One changes successful clock returns to `4294967296`; the other
does so only for sample number three, exercising the second conversion.

Three complete three-object graphs pass through the locked native admission
gate. Complete loaded text, relocations, exports and typed metadata are bound.
Every graph retains the original converter and a complete domain object.
Library text is checked before and after native calls. Stack analysis retains
the threefold margin and 4096-byte reserve. This ordinary proof does not qualify
the later CPL3 transport stack.

The host campaign prepares 75 independent cases, twelve calls retaining one
actual native owner buffer, and three controlled full-width refusals. The
retained sequence exercises second-conversion failure and retry at the same
canonical generation. Cases cover root shapes, full-width identities and
sample counts, producer gaps, replay, backward timestamps, equal-cycle and
quantized zero-width pairs, original-converter overflow, exhausted revision
and total capacity. All roots, complete scratch bytes and both guards are
compared with the independent oracle.

Saved replay disables process launch and target-library loading, then rechecks
every recorded call and original source/object identity. It adds zero native
or guest calls. The workflow always retains failures and successes, both as
raw files and a mode-preserving tar with complete member readback. Absolute
report paths and external tool identities remain part of replay qualification.

## Reproduction and boundary status

Use fresh output directories outside the repository:

```sh
python3 -I -S -B tools/build_task_hpet_handoff_bracket_v1.py \
  --output "$BUILD" --core-compiler "$CORE_COMPILER" \
  --disjoint-compiler-dir "$DISJOINT_PROFILE"

python3 -I -S -B tests/test_task_hpet_handoff_bracket_v1.py \
  --build-report "$BUILD/report.json" --output "$HOST_RUN"

python3 -I -S -B tests/test_task_hpet_handoff_bracket_v1.py \
  --replay "$HOST_RUN/report.json"
```

The workflow is `.github/workflows/native-task-hpet-handoff-bracket-v1.yml`.
Its initial ordinary campaign does not qualify privileged endpoints,
current-task ownership, interrupts, NMI, migration, SMP, scheduling, default
runtime adoption or full Linux compatibility. Whole-Linux acceptance remains
`HOLD`. Native and guest observations must be recorded from actual subsequent
runs, without promoting this source candidate to an execution result.
