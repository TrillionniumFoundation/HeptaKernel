# Native qualification of the boot fs-mask initializer

`native_disk_init_fs_umask_boot_v1` initializes the two ordinary records used
by the bounded singleton runtime: a 64-byte owner and a 112-byte frame adapter.
The entry accepts two mutable views, four machine argument words, and returns
a private u64 status. It requires both complete allocations to contain only
zero bytes before its first write.

Successful initialization publishes owner magic `HIAUMK01`, version 1,
context identity 1, incarnation 1, revision 1 and mask `0022`. The adapter's
four header words become 1. Opaque owner bytes and adapter scratch retain
their initial zero bytes. The magic is published last by the source protocol;
the bytewise stores do not provide atomic publication.

## Actual native result

The first local native build and host campaign passed on 2026-12-31 using the
complete original core and Disjoint compiler profiles from the transferred
evidence capsule. The existing compiler validator rechecked all four identical
Disjoint compiler executables, candidate source, locked input closure and
bootstrap report before compiling the initializer.

| Observation | Result |
| --- | --- |
| Exact correct source and independently compiled controls | Six objects |
| Empty-PATH compilation | Two identical outputs for every object |
| Native prelink per object | One object, one ABI record, zero external relocations |
| Literal correct calls | 545 |
| Retained calls | Eight across two freshly allocated lifetimes |
| Protected allocated calls | Twelve |
| Null-pointer shape probes | Fourteen |
| All correct initializer calls | 579 |
| Incorrect initializer calls | 257, detecting all five controls |
| Correct export stack | 2,488 bytes |
| Stack including existing margin and reserve | 11,584 of 65,536 bytes |
| Route or guest executions in this component campaign | Zero |

The literal inventory includes a zero success, fourteen invalid full-width
descriptor lengths, every one of the 176 byte positions containing each of
`1`, `128` and `255`, a previously initialized state, and two fully nonzero
records. All refusals must preserve both complete roots. Invalid descriptor
shapes return private `-22`; any nonzero byte or reinitialization returns
private `-16`. No success is inferred from a model-only run.

The retained campaign keeps each allocation alive across successful
initialization, attempted reinitialization, caller changes to owner revision,
mask and opaque bytes, and a caller change to adapter scratch. These later
attempts must preserve the actual preceding bytes. The second lifetime uses
new allocations.

Protected children place the roots at both edges of accessible pages between
inaccessible neighbors. Refusal roots are read-only during the actual call.
Separate children pass null roots with all fourteen invalid length pairs,
testing shape refusal before payload access. Ordinary calls use unaligned
roots with complete prefix/suffix canaries.

The compiled controls change the initial mask, change the busy status, ignore
nonzero owner bytes, ignore nonzero adapter bytes, or skip the first byte of
the zero scan. Every control retains its own compiled object and library,
native prelink receipt, stack result and first concrete differing call.

## Exact retained identities

The source SHA256 is
`8ac5d8a3f57e482b5b7fe8ec6ee4ba7f1f398d8bd36868ffd1b709789e77283f`;
the source ABI SHA256 is
`61bbf2ea58d170cb0db66ed5caed5f48aa62d59bd10556d4f628e1fc54912f80`.
The native object SHA256 is
`797858aa53478408f7dfd07294830221dd8d0145f18e0bc1f8529cb8e63d74c4`.
Its 3,874-byte complete text has SHA256
`e338cd152dcba9768590d2d22996921746a2dcf73b9a3249e4945613bd0f69d1`.
The 13,552-byte linked library has SHA256
`7d0dc41e5ddbbc3f2446bfe64a39b057319ad71cd2f187c62e7181cc99459289`.

The local build report has 101,386 bytes and SHA256
`abb76a0b1d0aab3c7bd459fe68b2b182e44959b7c6e671bd229f6f4644940a10`.
The host report has 2,029 bytes and SHA256
`2c8d22256a934271e0c088302b48bd27f1f7b44c31bff069479440c2d4267412`.
The build retains 181 exact source inputs. The correct object is exposed at
both `native` and `modules.correct.objects.initializer` for the separate
runtime image builder. Complete original text is checked against both the
linked text section and its actual executable load segment; ABI bytes must
also remain identical.

The complete local source/build/host/toolchain evidence is retained as
`umask-boot-native-evidence-local-r1.tar.xz`: 691,280 bytes, 467 members,
SHA256 `65c5f689f115198b1f3eaa9cc6c5ee3c7dddc21d2fb60b009daa2f25485a49ca`.

## Reproduction

Use new output directories for each attempt:

```sh
make -f tools/disk_init_fs_umask_boot_v1.mk test-native-disk-init-fs-umask-boot-v1 \
  FS_UMASK_BOOT_V1_CORE_COMPILER=/absolute/path/to/core/native-compiler-rebuilt-2 \
  FS_UMASK_BOOT_V1_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint \
  FS_UMASK_BOOT_V1_OUTPUT=build/disk-init-fs-umask-boot-native
```

The independent full User-view route is compiled through its own entry:

```sh
python3 -I -S -B tests/disk_init_umask_frame_v1_build.py \
  --user-views-compiler-dir /absolute/path/to/user-views \
  --output build/disk-init-umask-route
```

That entry uses the existing qualified User-view compiler and object contract
reader. It binds the exact inverse reconstruction of the original dispatcher,
the new source/ABI, both compile streams, twenty import records, one export
record and 36 external call relocations. It does not call the route on the
host or substitute any of the existing privileged providers.

## Integration scope

This native campaign qualifies the ordinary initializer. The exact runtime
must still establish the physical roots, execute initialization once before
first user entry, fail-stop on a nonzero result, exclude user aliases of the
context storage, and maintain single-active-entry custody. The component does
not authenticate an address or acquire a general Linux `current->fs` merely
because its bytes are zero or its identity fields equal 1.

The runtime109 image owns actual boot transport, whole-image relocation and
stack admission, guest syscall 95 execution, and preservation of the new tail
while retained routes execute. File-creation permissions and general
fork/clone/unshare semantics remain separate components. These component
reports retain `full_linux_acceptance: HOLD`.
