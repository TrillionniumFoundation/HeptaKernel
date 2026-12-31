# Native singleton fs-context boot initializer: execution evidence

The actual `native_disk_init_fs_umask_boot_v1` initializer passed native
qualification on 2026-12-31. The source, ABI and native harness are published at
[1c6a500](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1c6a500e73200f66c5bd6180ef73230f97daabbc).

The initializer accepts a fresh 64-byte owner and 112-byte frame-adapter root.
It publishes singleton fs identity/incarnation 1, revision 1 and mask 0022.
Malformed root lengths return -22 before memory access. Any nonzero byte,
including a repeated initialization, returns -16 with both roots unchanged.

| Recorded qualification | Actual result |
| --- | ---: |
| Correct native initializer calls | 579 |
| Literal cases | 545 |
| Retained calls across two allocated lifetimes | 8 |
| Protected-page / null-pointer shape calls | 12 / 14 |
| Incorrect compiled implementations | Five, detected in 257 calls |
| Compiled modules | Six, each compiled twice with an empty PATH |
| Frozen source inputs | 181 |
| Correct export function stack | 2,488 bytes |
| Required standalone stack including CALL and original margin | 11,584 / 65,536 bytes |
| Guest executions / default-runtime changes | 0 / 0 |

The incorrect implementations separately alter the initial mask, the busy
status, the owner dirty-byte check, the adapter dirty-byte check, and the first
byte check. The correct-call total excludes every call to those implementations.

## Retained capsule

`original-evidence.tar.xz` preserves the original successful build and host
records, their frozen sources, native objects, admission/link artifacts,
observations and selected qualified compiler artifacts. It contains 467 members
and 15,582,603 uncompressed bytes.

The archive is **691,280 bytes** with SHA-256:

```text
65c5f689f115198b1f3eaa9cc6c5ee3c7dddc21d2fb60b009daa2f25485a49ca
```

The publication coordinator independently matched the uploaded Git blob
`ac5c1b57111b4f57cb4bcc675a56aa7a38f20098` to that archive.
`evidence-manifest.json` records capsule-level and selected original artifact
identities. It is not a member-by-member inventory.

The archive's original layout is:

- `source/`: the 181 frozen source inputs.
- `run/build/`: the native compilation, admission, linking and stack evidence.
- `run/host/`: literal, retained, protected and incorrect-module observations.
- `toolchain/`: the retained Core and Disjoint compiler artifacts.

The original build report has SHA-256
`abb76a0b1d0aab3c7bd459fe68b2b182e44959b7c6e671bd229f6f4644940a10`.
The original execution report has SHA-256
`2c8d22256a934271e0c088302b48bd27f1f7b44c31bff069479440c2d4267412`.

Reports retain their original absolute recording paths. Extracting the archive
preserves those bytes; it does not rerun the initializer or rewrite receipts.
The system stack decoder is identified by the recorded stack reports; its
executable is not included in this capsule.

## Scope

This evidence qualifies the ordinary native initializer and its refusal
behavior. It does not qualify a guest boot, the complete syscall route,
multi-task fs ownership, fork/clone/exec lifetime, or VFS creation permissions.
The separately recorded full dispatcher compilation and frame-adapter native
results do not transfer guest execution credit to this capsule. Full Linux
acceptance remains **HOLD**, and the default runtime is unchanged by this batch.

The [qualification guide](../../docs/native-disk-init-fs-umask-boot-v1-qualification.md)
documents the native harness and reproduction prerequisites.
