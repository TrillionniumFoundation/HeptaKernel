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
The initial ordinary native campaign passed on commit
`62de178d686e5b555accd4b97535b5d230642924`: ten actual compiler invocations,
three complete graphs and ninety actual guarded native calls, followed by
no-execution saved replay. It reports zero guests and zero hardware samples.
A complete, separately bound IRET/Capture/return guest campaign remains required
for boundary credit.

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

## Ordinary native campaign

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

The host campaign executes 75 independent cases, twelve calls retaining one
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
`HOLD`. The ordinary execution result below does not qualify the pending
hardware boundary guest.

## Recorded hosted ordinary result

The corrected workflow ran at commit
`62de178d686e5b555accd4b97535b5d230642924`:

- [Workflow run 53256748663](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53256748663).
- [Job 164926295771](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53256748663/job/164926295771).
- [Raw artifact 18448379122](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53256748663/artifacts/18448379122),
  `native-handoff-bracket-53256748663-1`.

The job log records all eleven workflow stages as successful, including source
syntax validation, restoration of all thirteen pinned compiler profiles, fresh
native compilation, real native calls, saved replay, checkpoint readback and
artifact upload. The summary is `ORDINARY_HANDOFF_BRACKET_CI_PASS`.

| Observed result | Count or value |
| --- | --- |
| Actual compiler invocations | 10 |
| Complete objects in each graph | 3 |
| Complete graphs | 3: normal, first-high-zero, second-high-zero |
| Actual guarded ordinary native calls | 90 |
| Calls retaining one real native owner buffer | 12 |
| Controlled full-width nonzero returns | 3 |
| Maximum standalone stack requirement, including retained margin/reserve | 33,184 bytes |
| Saved replay recorded native calls | 90 |
| Saved replay fresh native calls, guests and subprocess calls | 0, 0, 0 |
| Actual hardware samples and guest executions | 0, 0 |
| Qualified actual boundary wiring | false |
| Strict hardware CPL3 residence | false |
| Existing CPU owner modification | false |
| Default runtime integration | false |

The final summary binds these exact raw reports:

| Report | Bytes | SHA256 |
| --- | ---: | --- |
| `build/report.json` | 184102 | `21417e134dee8ebedc1dd5ade06cd7c1450e63f1e83c534734a53d73defc472b` |
| `host/report.json` | 1767 | `a2b7704ad795252c638fafd70cdc0fd331289eb80ccc79a31305c7d173ff174f` |
| `host/saved-replay.json` | 233 | `24599e7e4a24f3a526c05d6da4b761e34254943368caeec74455ee5f09e48c53` |
| `static-report.json` | 2803 | `9b55292e2bd818ab0abcf1308c9796013c80fec79e21fbc12a20863cd60fc9cf` |
| `toolchains/report.json` | 25039 | `38d15eb9a7d0f4d7a3a4f64da2d8277c0b09a199713dbd6bd2a63d7547bb2d79` |

The uploaded ZIP is 50,134,417 bytes, with SHA256
`ee3ca1f64e8f441a665c8b60da79750fcf62209d2e4b28ce94e5d8fc2292fe29`.
GitHub reports its expiry as `2027-02-01T06:00:34Z`; this is a hosted artifact,
not a claim of indefinite preservation or a Library save.

The enclosed mode-preserving checkpoint tar is 166,799,360 bytes, SHA256
`ecea12798bf7762028837adabea65c3c74ef9b225f4fa66f5db7f0893108cc49`.
The archiver read back all 3,788 members, including 3,650 regular files and 88
executable files. It compared payload hashes, modes, uid/gid, timestamps and
the complete inventory, then re-inventoried the original directory. The raw
directory remains in the same uploaded artifact as a separate fallback.
Executable modes must be restored from the tar, using its accompanying
`readback.json` and `member-manifest.json`; the upload of loose files alone
does not preserve executable bits.

This result closes the ordinary owner transaction and full-width refusal
campaign for this source snapshot. Hardware acquisition, the real complete
IRET/Capture/return path and its integrated stack proof remain separate work.
