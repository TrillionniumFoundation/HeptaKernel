# Native positional preflight evidence

The initial native compile and both complete qualifications passed.
The final campaign retains 3623 complete-state cases, including 1568 original
owner comparisons, 38 protected-memory calls, 648 actual Linux positional
syscalls and sixteen detected normally returning compiled controls. No guest
execution or complete Linux syscall obligation is claimed.

See [the full component contract](../../docs/native-vfs-pio-preflight.md).

`complete-evidence.tar.xz` retains 652 regular files containing 32,804,023
uncompressed bytes. Its size is 458,684 bytes and SHA-256 is
`c4dc8299b2dbcfab6d6c0add6cff8ab056978ab3c6867407f50cf577b9cfec11`.
The namespaces are `initial-compile/`, `pio-preflight-r1/` and `pio-preflight-r2/`; each original
console output is retained alongside them. Repeated compile outputs are
reproduction evidence and are not added as new execution coverage.

The compressed manifest records all paths, hashes, modes and original
workspace locations. `final-report.json.gz` preserves the original report
bytes; `summary.json` supplies the counts and artifact identities. All
original files were reread unchanged after archive creation.

Verify without extracting or executing archived code:

```sh
python3 -I -S -B validation/native-vfs-pio-preflight-20261208/verify-evidence.py
```

Full Linux acceptance is **HOLD**. Admission does not dereference or validate
user mappings, copy payload, publish state, or implement fault recovery.

The final r2 run removes only a trailing blank line from the test harness.
Native source/object/text identities and all campaign counts are identical;
both original runs remain retained and are not counted twice.
