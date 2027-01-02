# Persistent TCP6 aggregate UDP6 trim regression

This directory preserves the fresh R3 ordinary-buffer native execution after
the executor reset. Its source repair was published in
`4913270ea5920235eab1b3392fc939f3e91b2b89`. The original R1/R2 local observations
were lost; they are not substituted or credited here.

The current endpoint completed 600 native calls: 300 independent expected
replies and 300 expected refusals. The exact predecessor completed 150 valid
suffix calls and refused all of them. All five TCP6 phases are covered. Every
call preserves the complete 640-byte TCP owner, including the queued data in
phases 2 and 3; 480,000 owner bytes were compared.

`native-evidence.tar.gz` has 118 regular members, including its manifest. The
archive is 5,914,391 bytes with SHA-256
`a4f774897f8f94e91a6509ca5d93f7b81cb041da1af54f5b6d181538d4dc0a8d`.
The 117 indexed data files total 20,823,671 bytes. Every indexed byte was reread
and checked before publication. `manifest.json` records each relative member,
its original provenance path, complete size and SHA-256. It includes the four
compile outputs, linked objects and libraries, frozen source inputs, original
compiler and tool executables, complete calls, and three saved-reader negative
controls. It excludes the Python standard library and dynamic runtime libraries.

`saved-verification.json` is the root's independent pure reader result through
the new Make target. `reader-controls.json` records rejection of a changed last
owner byte, an inflated call count, and a forged predecessor origin.
`remote-custody.json` records the independently checked remote copy.

These calls use ordinary allocated buffers and byte sentinels. Guest execution,
network transmissions, permission changes, signal probes and privileged subject
execution are all zero. The native run does not inspect loaded-memory text and
does not establish hardware isolation. Full Linux acceptance remains `HOLD`.

The archive uses relative names and does not automatically restore absolute
paths. To use the saved reader, restore the declared dependencies to their
manifest paths after checking sizes and hashes, keeping any existing files
unchanged, then run:

```sh
python3 -I -S -B tests/test_net_tcp6_udp6_trim_v1.py \
  --verify-report /tmp/heptakernel-c60-tcp6-udp6-trim-r3/report.json
```

For a new native execution, pass the qualified Core compiler and predecessor
source to `make test-net-tcp6-udp6-trim` using `HEPTA_COMPILER`,
`NET_TCP6_UDP6_TRIM_PARENT`, and a fresh `NET_TCP6_UDP6_TRIM_OUTPUT` directory.
