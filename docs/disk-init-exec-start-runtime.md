# Disk-init fetch and ELF preparation runtime coordinator

The default disk-init image now calls the HIA `native_disk_init_exec_start`
coordinator for init-file acquisition followed by ELF preparation. The image
contains 82 native objects. All 81 complete predecessor objects are retained
byte for byte; only the already qualified exec-start caller is appended.

This closes a bounded boot-coordination step. General Linux replacement,
`execve`, scheduling and unrestricted process ownership remain outside this
qualification. Full Linux acceptance remains **HOLD**.

## Behavior and physical roots

The coordinator receives three disjoint roots: a 4 MiB read-only disk view,
the 512-byte runtime state, and a 66,792-byte mutable late-boot region.
All three shapes are checked before any write. Startup occupies the first
152 bytes of the late region; the existing 1,104-byte gap is preserved; the
65,536-byte ELF buffer begins at offset 1,256.

The original fetch provider runs first. Its mutable image loan ends before
ELF preparation borrows a read-only image prefix and a separate mutable
startup view. Preparation runs only after successful fetch and a file size
within the existing capacity. No request is relocated, and no new view spans
an active stack.

The return is a 32-bit class: success, shape refusal, fetch refusal, or
preparation refusal. Fetch refusal copies the complete 64-bit private
diagnostic from runtime offset 304 to offset 24. Preparation refusal
publishes its complete 64-bit return at offset 24. Assembly tests the class,
reloads that full diagnostic for the unchanged fail-stop path, and publishes
phase 8 only after success. Original provider phases, counters and error
conventions remain; previously successful publications are not rolled back.

Assembly still transports roots, guards the class, publishes phase 8, and
routes control to failure or later boot stages. Remaining privileged boot
coordination is outside this change.

## Native and report binding

The component is an admitted six-object ordinary graph with 11 ABI records
and six rel32 call sites, under unchanged capacity 24. Its five original
providers are byte-identical to their predecessors. The full image links
the original 81-object prefix plus the new caller. Complete text from all
six component objects is bound in both final ELF formats; only declared
call relocations are reconstructed.

The native report retains its exact predecessor through a SHA-256-bound
JSON receipt. Verification checks path, length, digest, schema and exact
81-object composition, then runs the unchanged recursive verifier. The
current top-level closed-graph list comes from the actual predecessor graphs
plus the six-object graph. No mixed-profile prelink claim is added.

Actual linked-image checks establish late-region offsets and containment,
original writable PT_LOAD permissions, unchanged resident-root layout, and
exclusion of all four boot, fault, syscall and IRQ stacks. Read-only borrowing
is a logical capability property; existing hardware mapping permissions do
not change.

## Accepted qualification

The 2026-12-13 desktop campaign used the exact restored qualified HIA
compilers and pinned QEMU 10.0.13 binary. Host Python, GCC and binutils
identities were separately recorded. Compiler locks, profiles, native gates,
stack policy and object capacity remain unchanged.

| Check | Actual result |
| --- | --- |
| Whole runtime build and recursive verification | PASS; 82 objects |
| Complete predecessor comparison | 81 objects byte-identical |
| Native source/snapshot inventory | 374 exact pairs |
| Exec-start binding corruptions | 53 rejected |
| Preserved memory-admit receipt controls | 32 rejected |
| Preserved memory-start receipt controls | 7 rejected |
| Existing boot-stack controls | 48 rejected |
| Default PC/Q35 matrix | 12 boots; 308 complete returns |
| Init-file refusal PC/Q35 matrix | 10 boots; zero user returns |

The new 53 controls cover six predecessor-receipt corruptions, 24 assembly
instruction corruptions across both ELF formats, 12 native-text corruptions
across all six objects and both formats, and 11 physical containment, stack,
permission or root-layout changes.

The actual final-image maximum synchronous boot stack is 20,320 bytes.
The unchanged margin rule requires 65,056 bytes in the configured 65,536-byte
stack, leaving 480 bytes of policy margin. This includes the final caller,
root checks, thunk and complete reachable call chain.

The default matrix includes positive programs, missing secondary input,
malformed ELF, rejected layout, low memory and module overlap. The focused
matrix covers missing, directory, oversized, empty and invalid-read-block
init files on PC and Q35. It observes 10 real stat calls and six real read
calls and compares the complete 4 MiB backing disk per case, together with
the original work, stat and ELF-envelope refusal boundaries.

These 22 boots are the accepted runtime82 campaign. The earlier published
168-call standalone qualification is separate evidence and is not counted
again. Source/hash review adds no guest execution credit.

An independent saved-observation reader replays all 22 original boots and
308 complete 160-byte returns. It separately decodes full-width diagnostics,
phase/count/size/entry fields, startup records and ELF envelopes, and compares
83,886,080 complete backing-disk snapshot bytes. It rehashes 5,175 original
files without changing contents, modes or timestamps. The 374 native,
389 default-guest and 390 refusal-guest input maps bind to the reviewed
candidate. This replay adds zero kernel executions; its Python optimization
refusal was also executed. The native graph proof remains the separate
build/binding qualification above.

## Reproduction and retained evidence

Run the repository's pinned runtime builder, then the following entry points
with its canonical `--runtime-report` and a fresh `--output` directory:

```text
tests/test_disk_init_exec_start_runtime_binding.py
tests/test_disk_init_memory_admit_runtime_binding.py
tests/test_disk_init_memory_start_runtime_binding.py
tests/test_disk_init_boot_stack.py
```

The default and focused guest entries are `tests/test_disk_init_runtime.py`
and `tests/test_disk_init_exec_fetch_runtime.py`. Both also take the pinned
`--qemu` invoker and `--qemu-binary`. Build recipes and CI invoke the new
component and binding gates; no new raw-evidence upload route is introduced.

[The compact runtime summary](../validation/disk-init-exec-start-runtime-summary.json)
records exact accepted identities and counts. Complete build outputs,
snapshots, corrupted-image controls, observations, scripts and diagnostics
are retained privately.

An earlier primary build ended with signal 9 before qualification; its
cause remains unconfirmed. The first desktop submission had an unknown
historical launch outcome and was explicitly fenced against delayed launch.
A later sparse-source preflight stopped before compilation because eight
canonical Linux-reference files were missing. Those exact Git-bound files
were restored before the accepted build. None of these attempts is added to
the accepted 22-boot count.

See [the standalone contract](disk-init-exec-start-component.md) for complete
shape, phase, diagnostic-width and publication semantics.
