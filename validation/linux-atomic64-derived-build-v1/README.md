# Atomic64 derived helpers: actual HIA build

This packet records the first build of the six new raw_atomic64 helpers from
source commit `8e59029c0dfaadd01994b5d743aa60b33d955b0e`. The seven source files
and their source-only review were already frozen before this execution.

The original kernel-profile validator admitted the restored CAS64 compiler.
The builder then invoked that exact compiler twice with an empty PATH. Both
returned identical 2,832-byte objects. The object contains six locked cmpxchg
sites and no undefined symbols. Linking produced the 13,232-byte shared library
with exactly f0 through f5 as public text exports. Its .text is 2,047 bytes.
All seven build commands actually started and exited zero, without timeout.

[original/report.json](original/report.json) retains the exact source, compiler
qualification, original validator/lock, tools, argv, stdin, stdout and stderr
identities. The builder rechecked both source files and retained copies, the
original qualification and final object/library bytes before reporting PASS.
The existing qualified seed was used read-only and was not rebuilt.

[build-r1.tar.xz](build-r1.tar.xz) retains every original build file. The adjacent
[index.json](index.json) binds all 36 members, including 31 regular files and
5,937,150 original payload bytes. Complete archive readback verified every
member's kind, mode, size and SHA-256; all original files were rechecked after
packing. The archive itself is 203,224 bytes, SHA-256
`e9c758beb87e7cb7cbb7d4276420070965b0ee6e23d3fb7771c73ee7c7d220d0`.

This execution made exactly two HIA compiler calls. It did not compile or run
the C reference, load the produced subject library, run a native subject call,
run a guest, or change a production/default route. Native comparison remains
pending review and execution of its separate consumer. The ABI's source-stage
qualification fields remain the original historical snapshot.
