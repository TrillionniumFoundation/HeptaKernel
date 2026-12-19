# Resident statx source and static validation

This adds `src/x86_vfs_statx.hepta`, a separate ordinary link-views component exporting `native_vfs_statx(readbuf,mutbuf,readbuf) -> u64`. It uses the existing resident metadata request, canonical state, and bounded pathname rules. The production frame selector and its existing source-generation relations are unchanged. Connecting the new component to a frame, compiling it, admitting an object graph, or calling a target remains separate work.

The first source draft was not executed. Full review of the existing raw-frame adapter found that saved R8 is at byte **48**, while byte 56 is R9. The final source changes that one literal and preserves the first draft and its whole-file inverse relationship.

## Existing input and output contract

The three accessible roots have exact lengths 224, 4096, and 9024. The request is the existing 128-byte saved-register snapshot followed by the 96-byte two-row namespace. Request and state are immutable; the user root must be physically disjoint from them and stable for the call. The caller provides any ownership and synchronization needed to make those assumptions true.

| Statx input | Saved register | Byte offset | Interpretation |
| --- | --- | ---: | --- |
| Number | RAX | 0 | Low 32 bits must be 332 |
| Directory FD | RDI | 24 | Signed low 32-bit classification |
| Pathname | RSI | 32 | Full 64-bit virtual address |
| Flags | RDX | 40 | Low 32 bits |
| Output | R8 | 48 | Full 64-bit virtual address |
| Requested mask | R10 | 64 | Low 32 bits |

The offsets come from the complete RAW/SAVED tuples in the original frame test and all 16 copy pairs in the original frame adapter. Those files are read only as text. The packet constructor copies the complete saved-register prefix without reordering it.

Success writes the complete 256-byte little-endian Linux `struct statx` representation within `[0x600000,0x601000)`; the last valid output start is `0x600f00`. All metadata and pathname reads finish before output publication. The pathname and output may overlap inside the user root after resolution. All rejections preserve all root bytes under the accessible, stable-memory preconditions; faultable usercopy and rollback are not implemented.

## Honest metadata support

The result mask is **0x71f**: TYPE, MODE, NLINK, UID, GID, INO, SIZE, and BLOCKS. TYPE describes `stx_mode & S_IFMT`; MODE describes the remaining permission/mode bits. The fixed resident mode is 0100600, inode identity is 1 or 2, and logical size is read from the current canonical inode.

The existing resident allocation policy reports eight 512-byte blocks for each fixed 4096-byte resident allocation, including an empty logical file. It does not round the block count from logical size. Link count is the existing resident-object policy of one; dynamic namespace aliases do not introduce general hard-link accounting. UID/GID are the resident initial-root policy, without a new permission engine. Logical device 1 is serialized as major 0, minor 1 using the fixed Linux device-number formulas; no physical mounted-device identity is claimed.

The entire output is cleared before the seven packed qword stores. Times, birth time, attributes, mount IDs, DIO alignment, subvolume and atomic-write fields, and every reserved byte remain zero. Their result-mask bits are clear. Zero is not represented as evidence that those facilities exist. RAM-file generation remains a generation counter, not a fabricated timestamp.

Available metadata is returned even if unrequested, including when the request mask is zero, as permitted by the fixed UAPI contract. Unknown request bits are ignored except the reserved bit 0x80000000.

## Admission and errno order

The component retains its existing root-size, syscall-number, pathname-capture, canonical-graph, execution-pin, and active-writer rules. In particular, malformed graph state can return EIO before later Linux-style mask errors; this is an explicit component precondition, not whole-Linux errno equivalence.

After capture and the graph guard, both descriptor and pathname branches reject the reserved request bit or the invalid combined sync flags 0x6000 with EINVAL. A captured empty pathname with a nonnegative signed FD takes the existing descriptor path and skips only the ordinary unknown-flags filter. The common reserved/sync checks are never skipped. The ordinary pathname path admits only 0x7900 flags, before returning any retained pathname-capture error.

This corresponds to the pinned Linux syscall entry using `filename_maybe_null`, then `do_statx_fd` for a null captured name and nonnegative FD, or `do_statx` otherwise. Both common functions perform reserved-mask and sync-pair checks before lookup. `vfs_statx` performs its ordinary flags check before `filename_lookup` returns a retained `ERR_PTR` capture error. Bounded two-file paths, absence of symlinks/directories/mounts, and local-only sync behavior remain narrower than Linux.

The full-width u64 result contains 0 or the two's-complement errno. Existing errors include EINVAL, ENOSYS, EIO, EBADF, ENOTDIR, EOPNOTSUPP, ENOENT, ENAMETOOLONG, and EFAULT. No descriptor, cursor, generation, or canonical inode is mutated.

## Complete source provenance

The parent is the whole fixed `x86_vfs_newfstatat.hepta` blob a7bb2be7e0524904d3ed5e7ee170704a5edf7278. The new module has 26 functions. Twenty-four entire helper bodies are preserved by private-name renaming. Only the entry and serializer have semantic changes. Thirteen graph/read helpers are also compared against the complete existing fstat helper bodies. The original frame embeds the original parent functions unchanged; old authors, tests, and support modules are never imported or invoked.

The new static tool exports a pure text derivation that reconstructs the final candidate and reverses it back to the complete parent. It parses the entire candidate's closed HIA syntax, typed SSA, control-flow edges, call signatures and effects. It binds every register copy, Linux field offset, support bit, admission expression, and serialization interval to fixed source. The pure oracle uses separate per-field writes; the qword data projection is only a mathematical representation of the exactly recognized serializer, not an HIA interpreter.

The frozen first-check plan covers all 8194 inode/size combinations, complete 256-byte results, finite request-mask/flag/address cases, whole abstract user/canary buffers, and eight refusal controls. These are planned checks until the original terminal and complete report establish observation. The checker uses only the captured, whole-pinned new oracle module. Its previous parser implementation is copied as source text, not imported.

## Primary baseline and execution boundary

All Linux references are the complete original files from [gregkh/linux at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d): `include/uapi/linux/stat.h`, `fs/stat.c`, `include/uapi/linux/fcntl.h`, `arch/x86/entry/syscalls/syscall_64.tbl`, `include/linux/fs.h`, `fs/namei.c`, and `include/linux/kdev_t.h`. Their complete identities and original GitHub read responses are preserved; no C preprocessor, make, compiler, or Linux function is executed.

The frozen static recipe clears the inherited environment and PATH, uses a 128 MiB V8 old-space limit and a 30-second timeout with five seconds of termination grace, and rereads all 26 data inputs plus the new checker and manifest. Complete original stdout, stderr, tool terminal records, and any failure must be retained. A source-stage review, syntax-only check, or queued action is not a static-result pass.

This work has zero HIA interpretations, HIA compiler calls, old author/test calls, target/native calls, guest calls, or frame-owner calls. General filesystem behavior, real usercopy, object/runtime admission, SMP, and full Linux acceptance remain HOLD.
