# Runtime102 native consumers: seven fresh runs and eight retained replays

All 15 distinct ordinary-native consumers now have passing evidence bound to
the same complete runtime102 image. Seven original consumer mains ran afresh
in two subsets; eight earlier passing consumers were revalidated through the
existing retained-evidence adapter. Each of the three outer reports then
passed a separate fresh-process saved verification.

This is a union of three qualified evidence sets. Neither fresh subset claims
to be a single all-15 campaign. The retained-eight readback adds no native
calls, compiler executions, host faults or guests. These host consumers do
not add guest execution credit. Full runtime-consumer-matrix qualification,
default-profile promotion and whole-Linux acceptance remain unchanged;
`full_linux_acceptance` is `HOLD`.

## Source and candidate

All work used the clean detached checkout
`/home/qq/hkdc873-native15-source-r1` on ai395 at commit
`d40408ff3ce24dfd5bb1fce926ef11acd352403d`.
The final `git status --porcelain` was empty. The sparse source checkout
includes the exact eight tracked files in
`validation/native-vfs-write-commit-20261208/linux-reference`, required by
the original iovec evidence closure.

The immutable candidate is
`/tmp/heptakernel-f6ac-cache/actual-r1/revisions/20261226T114632Z-ed0467259cea/build/guest32.elf`,
2,519,212 bytes, SHA-256
`11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
The original runtime report and component-object bindings remain intact.

## Fresh original consumers

| Target suffix | Actual original result | Additional observations |
| --- | --- | --- |
| `exec-start` | 168 coordinator calls | 54 original-provider and 114 controlled-import calls |
| `owned-path-caller` | 102 native caller calls | 410 instrumented import calls; zero real VFS provider calls |
| `owned-open-caller` | 270 native caller calls | 254 owner entries and 796 instrumented import calls |
| `owned-iovec-caller` | 325 native caller calls | 285 one-page differential cases and 4,921 instrumented copy calls |
| `owned-piov-caller` | 387 native caller calls | 325 retained vector cases and 5,047 instrumented copy calls |
| `owned-piov2-caller` | 1,372 native caller calls | 387 retained positional cases, 325 retained sequential cases and 11,640 instrumented copy calls |
| `owned-fionread-caller` | 381 native caller calls | 361 owner entries, 48 full-width ENOTTY returns and 302 instrumented import calls |

The first target is `test-native-disk-init-exec-start`; the other six begin
with `test-disk-init-`. Original scope and count fields are preserved. Counts
with different meanings are kept separate and do not represent additional
guest syscalls.

## Retained original consumers

The retained group consists of callback-observe, exit-publish and
fault-publish native coordinators and their three transport consumers, plus
native paging-start and anon-start. Their original complete reports, source
receipts, artifact inventories and saved semantic payloads were reread from
the frozen baseline83 campaign. The unchanged whole component objects were
bound to runtime102. No original main was rerun in this group.

The old retained-eight r2 aggregate failed because observer imports grew its
source census after the initial freeze. The current already-implemented
`preload_observers()` authenticates and imports the observer definitions before
both freezing inputs and saved verification. Running that existing correction
resolved the drift. No source was edited for these campaigns.

## Durable processes and reports

All six processes below terminated with exit 0, complete durable output and
no timeout.

| Group | Execution/readback job | Fresh saved-verification job | Original outer report SHA-256 |
| --- | --- | --- | --- |
| First three | `1a2b53d7ad7-d253-37e77` | `1a2b55001ed-d253-382d8` | `958aca660d824b7727bcf6dd2b45314f39af9ef7e21420e1cb9706e23b024cd2` |
| Last four | `1a2b53d9cc1-d253-37e80` | `1a2b554a53c-d253-3840e` | `04792e3e8cdf86f9cd80076c0d083bc4e4f5f559201128344a011811c9cc9efb` |
| Retained eight | `1a2b54d4f64-d253-38254` | `1a2b554af6f-d253-38413` | `cb5aec5a092244c885526f7aa2bd053592f8764494a4b72f79dbf711ca0c9b17` |

The complete fresh output trees remain at
`/home/qq/hkdc873-native15-first3-r1` and
`/home/qq/hkdc873-native15-last4-r1`; the retained readback tree is
`/home/qq/hkdc873-native15-retained8-r1`. They respectively bind
628/628/632 source inputs and 2,579/2,009/632 output artifacts. Their output
trees were not changed after their complete inventories were frozen.

`execution-evidence.json` records all report identities, per-target count
fields, runtime and source identities, replay output receipts, terminal
process states and preserved failed-attempt report identities.
`reports-and-readbacks.tar.gz` contains its exact copy, all three original
outer reports, and the six saved stdout/stderr files. It has ten members,
992,059 bytes, and SHA-256
`757da37de2d7f4e2b58bd91f8036bbe1ff07466c493245733b57547c4b5ebcfd`.

This compact archive does not contain the complete payload corpus or all
historical dependencies. Saved verification requires the original immutable
paths and tools on ai395. The earlier `native7-r1`, `retained8-r1` and
`retained8-r2` reports under `/home/qq/hk6bd` remain `FAIL` and unchanged.

```sh
python3 -I -S -B tests/test_host_disk_init_fault_controls_native.py \
  --verify-report /home/qq/hkdc873-native15-first3-r1/report.json
python3 -I -S -B tests/test_host_disk_init_fault_controls_native.py \
  --verify-report /home/qq/hkdc873-native15-last4-r1/report.json
python3 -I -S -B tests/test_saved_disk_init_fault_controls_native.py \
  --verify-report /home/qq/hkdc873-native15-retained8-r1/report.json
```
