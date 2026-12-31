# Resident legacy getdents in the ext2 FD owner

Status: **source prepared and reviewed; execution pending**.

This isolated owner candidate adds the x86-64 LP64 legacy `getdents` selector, syscall **78**, to the existing resident ext2 FD owner. Its public entry points are still `native_ext2_dir_fd_init`, `native_ext2_dir_fd_open` and `native_ext2_dir_fd_dispatch`. The candidate is an alternative object with the same exported names. It must not be linked beside another definition of those exports.

## Source and transaction

The implementation is [ext2_dir_fd_stat_owner_legacy_v1.hepta](../src/ext2_dir_fd_stat_owner_legacy_v1.hepta), with its [ABI](../compatibility/native-ext2-dir-fd-stat-owner-legacy-v1-abi.json) and [source author](../tools/author_ext2_dir_fd_stat_owner_legacy_v1.py).

Four exact source edits derive it from the pinned original stat owner. They add a legacy coordinator import, extend two dispatcher edges through four new blocks, and add one complete 58-line helper copied from the old helper with two name changes. The original 120 other functions, including the complete nr217 helper, remain byte-exact.

Dispatch validates the complete resident context/output shapes and common owner state before recognizing the full 64-bit syscall number. It then resolves the low 32 bits of the descriptor, requires a directory, and uses the low 32 bits of count. A normalized count above 4096 returns `EINVAL` before staging or image processing. A valid regular descriptor returns `ENOTDIR` before the count/image checks.

The helper passes the bound external inode and the current canonical open-file-description cursor to the legacy coordinator. It stages all 4096 caller-output bytes before the provider call, closes both mutable subview loans, and reads the provider's actual returned cursor. The original cursor transaction then decides whether the full staged output can be published.

| Returned cursor | OFD generation | Outcome |
| --- | --- | --- |
| Unchanged | Any admitted generation, including `UINT64_MAX` | No increment; publish the stage and return the provider result |
| Changed | Below `UINT64_MAX` | Increment once, update cursor and binding/mirror, then publish |
| Changed | `UINT64_MAX` | Return `EOVERFLOW`; preserve authority and caller output |

The cursor transaction applies even when the provider returns a negative value or zero. Leading deleted entries can move the first-live position before a capacity refusal; a deleted-only directory can move to EOF. A successful prefix also depends on admitting its cursor transaction. An exhausted generation withholds that prefix from the caller.

## Exact resident boundaries

| Region | Half-open byte interval |
| --- | --- |
| Request | `[0,128)` |
| Authority: header, typed rows, canonical state and mirror | `[128,18688)` |
| Staged output | `[19200,23296)` |
| Coordinator scratch | `[23296,1336192)` |
| Caller output | Separate resident owner, exactly 4096 bytes |

An overflow refusal preserves all **18,560 authority bytes** and all **4096 caller-output bytes**. Scratch can retain the attempted provider result. Coherent terminal-generation fixtures must set canonical generation, its typed binding and the mirror consistently; otherwise the earlier common guard returns `EIO`.

Descriptor aliases resolve the same canonical OFD and share its cursor/generation. Retained-call tests must carry the complete actual returned context/output between calls and apply only their declared request edits. Reconstructing the authority or scratch between calls would test a different history.

## Legacy record layout

A record has inode at offset 0, cookie at 8, a two-byte record length at 16, and name at **18**. Its length is `align8(name_length + 20)`. The name terminator follows the raw name, while the type byte is at **record_length - 1**. Padding and the complete unused output suffix are preserved by the resident provider.

The existing nr217 path retains its original dirent64 layout. Existing owned enumeration checks nr217 and reads name/type at 19/18; it is outside this candidate's legacy interface. The old enumeration and stack-owner sources are retained as provenance, and do not supply new compiled stack acceptance.

## Reproducible source package

The source author exposes `source_paths`, `verify_inputs`, `generate` and `check`. Its fixed input set is 39 existing files plus the new HIA, ABI and author: **42 files / 1,289,966 bytes**. The original 31-file legacy coordinator core remains exact.

The [core source package](../validation/native-ext2-dir-fd-stat-owner-legacy-v1-20261230/core-source-r1/) retains the complete 45-member source history, four-window derivation, original Linux source regions, author preparation report and independent/root source reviews. This document is outside the author's 42-file executable-input set. The focused reference and its contracts are a separate source increment.

The author can check exact bytes and the inverse derivation. A source check does not establish machine-code, stack, native, owned-enumeration, faultable user-copy or guest behavior. No such execution was performed for this increment. Default runtime and full-Linux acceptance remain unqualified.

## Remaining execution gates

The next validations are the focused reference contracts, exact native tool/input admission, compilation and linkage of the new owner with its legacy provider, bounded stack verification, retained-call native comparison and the owned enumeration/user-copy integration. Each needs its own actual output evidence. The original desktop transport is unavailable at this source publication, so this package records prepared work without inventing runtime results.
