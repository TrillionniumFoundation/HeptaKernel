# Callback producer V7 retained native evidence

The final release attempt is **R3**. Its complete build, host execution and
fresh-process saved replay passed. The source contract and reproduction commands
are in [the implementation document](../../docs/native-default-task-callback-producer-tls-v7.md).

The archive preserves separate `attempts/r3/native` and `attempts/r3/host`
trees, including all source snapshots, original objects, compiler stdout/stderr,
native admission inputs/results, linked libraries, stack reports, complete
before/after observations, ENTER/RETURN journal, and the three independently
compiled incorrect-implementation graphs and observations. The original core
compiler and complete released Disjoint input directory required by the saved
verifier are included under `dependencies`; the exact decoder binary is retained.
`current-source` supplies the complete 59-file final checker/source closure and
the implementation document.

## Final R3 execution

| Observation | Count |
| --- | ---: |
| Whole objects / ABI records / external rel32 sites | 5 / 25 / 8 |
| Standalone producer calls | 1892 |
| Direct V7 → unchanged V6 completion calls | 1940 |
| Full corpus calls | 3832 |
| Inaccessible-pointer shape calls | 36 |
| Production native calls | 3868 |
| Separately compiled incorrect implementations detected | 3 |
| Calls reusing preceding actual backing allocations | 63 |
| Complete accessible mapping bytes compared | 55,033,856 |
| Final frozen source inputs | 59 |
| Native / host artifact inventory entries | 101 / 50 |

The final build has ten production object compilations, one production gate
compilation and one production native admission. Three controls add three object
compilations, three gate compilations, three admissions and three incorrect
implementation calls. No guest, privileged TLS or full User-view bridge runs in
this ordinary campaign. Whole-Linux acceptance remains `HOLD`.

The unchanged stack policy is `3 * (maximum + 8) + 4096`, with 65536 bytes
available. The producer requires 27376 bytes; direct completion requires 61552.

## Earlier attempts and attribution

`attempts/preflight` contains one preliminary V7 object compilation and its empty
stderr. It performs no subject or gate call. R1 contains the first five-object
build and 3829-call passing corpus. R2 adds the original partial cleanup/wake
history, the inaccessible-pointer calls and all three compiled controls; it
passes 3868 production calls plus three incorrect-implementation calls.

R3 additionally snapshots nine original compiler-validator files reached through
path-valued report fields. It rebuilds and repeats the complete extended corpus
against that frozen closure. HIA source, production object and stack-policy bytes
are unchanged between R1, R2 and R3. Each attempt keeps its original reports and
source versions. Earlier execution is not credited again toward final R3 totals.
`summary.json` gives separate counts and total work actually executed across all
attempts.

## Archive validation and replay

`manifest.json` lists every regular archive member, original absolute path,
length, mode and SHA-256. The package builder rereads every compressed member
and compares it byte for byte and mode for mode with its original file. It
refuses to overwrite an existing archive or manifest. The archive contains no
symlinks, hard links, device nodes, absolute member names or parent traversals.

```sh
python3 -I -S -B validation/native-default-task-callback-producer-tls-v7-20261228/package.py
```

This verifies all archive bytes without extracting or executing native code.
`--compare-originals` additionally requires the still-present original paths.
The final native/host reports record their exact locations under
`/tmp/hk34130-producer7-native-r3` and `/tmp/hk34130-producer7-host-r3`; restore the
selected attempt there and its selected source/qualification inputs to their
recorded locations to replay unchanged report identities. Keep older source
snapshots separate. Reuse an installed decoder only when its identity matches;
do not overwrite system tools merely to restore evidence.

```sh
python3 -I -S -B tests/test_default_task_callback_producer_tls_v7_host.py \
  --verify /tmp/hk34130-producer7-host-r3/report.json
```

Saved replay makes zero new compiler, native admission, subject or guest calls.
It rechecks source closure, original compiler qualification, complete native
text and metadata, stack, the full case catalog, raw observations, guards,
reused allocation addresses and all controls. Actual physical callback and
default-image integration remain separate acceptance requirements.
