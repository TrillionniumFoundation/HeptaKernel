# Versioned cached import observers for getrusage

These separately generated versions cover the existing rusage, values-step,
mapped-copyout and captured-frame build observers, their two host campaigns,
and two Linux-reference observers. Their report and counter schemas contain
`cached-observers.v1`. Old observers and evidence retain their identities.

`tools/author_getrusage_cached_observers_v1.py` pins eight original SHA256
identities. Every replacement records exact before/after text and a required
count of one. Generation requires reverse reconstruction of the original
bytes and byte-identical unchanged function bodies. The manifest records
every replacement, input/output identity and unchanged function digest.
Fresh binding regenerates applicable observers and verifies the helper,
generator, manifest and this document. These files and all executed observers
are added to the current source closure.

The process-local cache stores only immutable tuples of absolute import
heads, preserving ast.walk order and duplicates. It is bounded to 256 entries
and indexed by path and parser filename. Every caller still reads the complete
current file before lookup. Reuse requires equality of all immutable bytes;
size, timestamps and hashes cannot establish a hit. Changed bytes are parsed
again, including equal-size changes with unchanged timestamps. Syntax errors
remain errors. Eviction only causes another parse.

All four nested closure traversals remain. Every candidate in the same
root/tools/tests directories is reprobed; existence, symlink and containment
checks remain. Dynamic toolchain-lock globs and JSON-derived seeds stay fresh.
Closure membership never comes from saved filenames. Every current/saved byte
comparison and SHA256 check remains. Original critical AST parses stay fresh;
generated build/host observers receive additional fresh critical AST parses.

The mapper's 409 and frame's 231 entries, allocation lifetimes and global
disjointness checks, complete roots/canaries, reuse cases, four-phase journals,
complete loaded-text checks, graph/tool/compiler verification and checks before
and after each native entry remain. Native sources, ABIs, oracles, compilers,
linker gates and stack policies are unchanged. Default syscalls, guests, live
accounting and faultable usercopy are not qualified. Linux acceptance is HOLD.

```sh
python3 -I -S -B tools/author_getrusage_cached_observers_v1.py --write
python3 -I -S -B tools/author_getrusage_cached_observers_v1.py --check
```

Generated scripts retain predecessor command-line arguments. Use matching
`*_cached_v1.py` build, host and Linux observers throughout a fresh campaign.
Fresh cached reports cannot substitute for old-schema reports; existing
receipts are not relabeled or promoted. Isolated equivalence fixtures belong
under `/dev/shm`. Timing and successful campaign claims require actual fresh
receipts, not the generation manifest.
