# Complete original llist CI evidence — run 52976971449

This capsule preserves the original GitHub Actions artifact and the completed
Linux llist qualification from commit
`700136703d8f484c28f867c338a041514bb59210`.
The original run, job 164026513209, component execution, complete archive step and
artifact upload all finished successfully. The original artifact ID is
18334663018. The complete decoded job log and original run/job/artifact metadata
are retained here.

## Actual llist result

The original retained raw records independently reproduce **6,014 returned HIA
calls and 6,043 returned original-C calls**. Calls are counted after return; the
two implementations are not required to have identical retry counts.

The completed matrix has 51 sequential calls per implementation, two private
data controls, four concurrent phases across the two modes mpsc-del-first and
mpmc-del-all, and 8,192 retained owned nodes per implementation. The original
qualification includes two HIA compiler invocations, two C compiler invocations
(reference library and pthread driver), one native driver invocation, and zero
guest executions. This CI campaign did not execute the separate source-error or
optimization-refusal llist controls.

The archive also preserves all preceding atomic64-unless, signed, and bitops
steps. Their reports remain separate. In this run the retained bitops report
records 454,682 HIA calls and 459,310 original-C calls.

## Original bytes and recovery

The 38,151,657-byte original ZIP has SHA256
`18ed4fac8b506ae3f560460ee5744ac2e29fd67526bc0285e9178baa9dfbd1ac`.
Its 37 consecutive parts preserve every original byte. The original tar is
35,910,588 bytes with SHA256
`e240585ee875ceab985bed882484cac532622ae5c7c7b93555b5fbec8dbcc7b9`.
The index binds 10,812 members, including 269,448,626 bytes of regular-file
payload. All file bytes, SHA256 hashes, directory/file kinds, and modes were read
back. The original root mode is 0700. All 9,258 frozen source files also match
their original Git blob identities.

The first local archive audit completed successfully, but its local output tree
was lost when the executor reset. That original local report is not recreated.
All ZIP parts had already been stored as Git objects. The original authorized
GitHub artifact was materialized again after the old download URL returned HTTP
403; both full ZIP readbacks and every regenerated part match the original pins.
The included recovered archive audit and saved-record replay are newly executed
pure readers over the same original bytes. They compile and execute no subject.

## Restore and independently read saved records

From a checkout containing this directory, run:

```sh
python3 -I -S -B restore_capsule.py --capsule-dir . --output /tmp/llist-ci-restored
```

The output must be new and outside this capsule. The restorer verifies every
listed companion and part, reassembles and reads back the exact original ZIP,
checks every tar member against the original index, preserves modes in a fresh
tree, and invokes only the original pinned driver's schedule, ELF and raw-data
decoder functions. No native launcher, compiler, guest, or original main entry
point is called.

Original absolute paths and device/inode/timestamp versions remain unchanged in
the original saved reports. A separate explicit archive path mapping checks
retained bytes and modes. Historical filesystem versions are not claimed to
have been recreated on this host.

`capsule.json` binds the complete original ZIP, its parts, and all listed companion
files. `original/` contains convenient unmodified excerpts; the ZIP contains the entire
original CI evidence tree, including all sources, compiler inputs and outputs,
libraries, complete raw maps/return records, commands, streams and resource data.
The publication manifest additionally binds the independently executed capsule
restoration proof.

## Scope

This is bounded native x86-64 qualification over owned host RAM with the original
pinned Linux C reference. It does not establish kernel runtime integration,
reclamation, NMI qualification, an all-architecture memory-model proof, guest
execution, or a complete Linux rewrite. Those broader gates remain HOLD.
