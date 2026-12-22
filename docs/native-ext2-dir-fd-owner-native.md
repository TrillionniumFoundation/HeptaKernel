# Native ext2 directory FD/OFD qualification

The native owner adds persistent directory identity and cursor ownership to the original canonical descriptor layout. See [the ABI and component design](native-ext2-dir-fd-owner.md), [the retained execution packet](../validation/native-ext2-dir-fd-owner-native-20261222/README.md), and [the default-runtime interface review](../validation/native-ext2-dir-fd-owner-native-20261222/runtime-interface-review.md).

## Running the native and saved campaigns

After reproducing the released Core, Views and Disjoint compiler directories through their original bootstrap commands, run:

```sh
make native-ext2-dir-fd-owner
make native-ext2-dir-fd-owner-verify
```

The compiler locations, output directories and Python executable can be set with EXT2_DIR_FD_CORE_COMPILER, EXT2_DIR_FD_VIEWS_COMPILER_DIR, EXT2_DIR_FD_DISJOINT_COMPILER_DIR, EXT2_DIR_FD_OUTPUT, EXT2_DIR_FD_SAVED_OUTPUT and EXT2_DIR_FD_PYTHON. Each output must be a new campaign directory. The Make targets preserve the original executable CLIs and perform no implicit compiler bootstrap.

The saved target takes the original report and starts a complete native replay with the retained objects. It compiles no new HIA object and checks the new full journal against the original. Rechecking old logs without executing objects is a separate evidence review and must not be described as this saved replay.

## Verified composition

The final host cohort performs 453 owner calls, three separately compiled semantic controls, and four native gate calls. Its native compilation count is 17; its saved replay repeats the same calls with zero compilation. The owner imports the existing four-object coordinator graph, giving five objects, five rel32 edges and seven exports in each linked graph.

The 453 owner calls include 215 selected cases, 32 lifecycle steps, 13 capacity steps and 193 directory-walk calls. The complete walk results cover 1,026 maximum-directory records and all 249 real-image records. Each lifecycle step passes the actual complete previous context into the next request. Shared descriptors observe the same OFD cursor; separately opened descriptors have independent cursors. Final close and dup2 replacement discard the correct typed binding before reuse.

The final HIA source is 189,105 bytes with SHA-256 28cb78b83d0f020e17fbaf108df9c7fdcff9a3e0235a1af0d893d5cad32a6700. It preserves 92 complete original helpers and adds 20 functions. The ABI, compiler and provider contracts are unchanged by the extra final R2 replacement case.

## Qualified boundary

The API owns a 1,336,192-byte resident context and a separate exact 4,096-byte output buffer. Its image is immutable and its FD/OFD graph has one exclusive owner for the entire lifetime. It opens a selected ext2 inode; pathname lookup and user pointers belong to a subsequent perimeter.

The ordinary getdents64 path stages records, obtains the provider's actual post-enumeration cursor, checks generation admission, commits authoritative state and only then publishes the output. A negative or zero return can legitimately advance over tombstones. The three compiled controls prove that cursor omission, premature publication and stale final bindings are observable failures.

The source-only cohort retains six actual tests and no native execution. The separate final native cohort and its real saved replay establish the resident behavior above. The existing five-object device guest qualifies directory enumeration but does not contain this FD owner; a six-object owner/device guest is separate work. The default caller still needs full captured-frame admission, bounded checked copyout, one authoritative descriptor graph and physically admitted workspace before the component can become syscall 217 in the default image.
