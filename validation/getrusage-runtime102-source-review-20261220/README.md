# getrusage / runtime102 source integration review

The source and layout review passed on the candidate tree
`a1f26355e18b40cafa0a54c97ff2f18203083896`. The executed local commit was
`d9113123ccfdf4034b8392a132807c65fa33821b`; the published source commit
`7eeefd262c7bc170dfd03eb249435385696f8ed0` has the identical complete tree.
The local commit object is retained as `source-commit.txt` for the observers
that require the original HEAD identity. It can be restored with
`git hash-object -t commit -w source-commit.txt` after fetching the published
candidate tree. The evidence commit itself is not the executed source HEAD.

| Check | Result | New execution |
| --- | --- | --- |
| Accounting integration unit controls | Six tests passed | No HIA subject calls |
| Accounting source projection | Complete 102-input closure passed | No compiler, subject or guest calls |
| Versioned wait4 provider controls | Six tests passed | No HIA subject calls |
| Current retirement integration | 250 qualified sources and 175 original imports checked; saved readback passed | No compiler, subject or guest calls |
| Selected runtime102 workspace layout | Relative layout and saved readback passed | Four host assembler invocations; no HIA compiler, subject or guest calls |

The accounting projection retains 532 historical subject observations. They
are not new calls and are not reassigned to this combined candidate image.
The current retirement checker retains the original inputs and explicitly
recovers two historical source files. The layout checker assembles its four
declared relocatable objects; it does not boot a kernel.

The first retirement and layout invocations used an output directory outside
the required repository `build/` directory. Both refused before their work.
Their failure logs remain in the archive. Fresh invocations using the required
directory, followed by independent saved readback, passed.

`evidence.tar.xz` contains 55 original files and its embedded manifest. Its
82,364 bytes have SHA256
`54f2f267f06f8c9121c395db1517b0d672291fae2ee94719bc5ff03186544716`.
Every member was decompressed and checked against its recorded size and
SHA256. Packaging added no subject, Linux or guest calls. The manifest records
the exact commands, original paths, full file identities and scope.

The saved observers still require their original absolute paths, source HEAD
and trusted host toolchain. The archive does not contain the whole source
checkout or host runtime. Source contents remain available in the published
candidate tree and its historical Git objects. This is source/layout evidence;
the combined runtime image, default syscall route, authoritative live task
accounting and guest execution remain unqualified. Full Linux acceptance is
**HOLD**. This review branch is not promoted to `main` by these results.
