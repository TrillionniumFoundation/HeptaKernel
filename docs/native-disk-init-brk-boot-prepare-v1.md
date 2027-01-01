# Cold shared-VM load ranges and memory policy

`native_disk_init_brk_boot_prepare_v1` supplies the ordinary boot metadata that
the prepared shared coordinator reads during `sc_initial_stage`. It takes the
accepted immutable ELF and the configured 65,600-byte system owner, calls the
existing native memory-policy provider on a 128-byte subview, and publishes the
ELF memory ranges and the configured heap ceiling in that same system owner.

The ordered composition is shared-v2 configuration, this metadata producer,
then `native_disk_init_prepared_shared_anon_init_v1`. The prepared initializer
retains responsibility for the canonical brk state, combined owners and real
page-table publication. The cold producer does not call privileged backends.

## Input and publication contract

The export uses `readbuf, mutbuf`, four machine words and a full `u64` result.
The image must be 176..65,536 bytes and the system must be exactly 65,600 bytes.
Both shapes are checked before either root is read. The two roots must be
disjoint; the caller holds exclusive system ownership and the same immutable
accepted ELF throughout the call.

Before writing, the producer checks all 32 configuration words, the original
physical-range and alignment rules, and every byte of the two cold regions
`[256,4096)` and `[8192,40960)`. The existing initial PMM owner in `[4096,8192)`
and the pool/claim region remain unchanged. Configuration therefore precedes
this producer: a policy or other metadata already placed in the cold regions
causes `-EBUSY` without a policy call or any write.

The native policy provider receives the exact image view and a checked
`system[1280:1408]` mutable subview. Its loan ends before the parent system is
used again. Every nonzero private result is returned at full width. A policy
refusal leaves both complete roots unchanged under the pinned provider's
contract.

After successful policy admission, the producer reads the two actual ELF
`p_vaddr` and `p_memsz` fields. It publishes:

| System offset | Bytes | Value |
| --- | ---: | --- |
| 1,168 | 8 | Code segment virtual start |
| 1,176 | 8 | Code start plus its memory size |
| 1,184 | 8 | Data segment virtual start |
| 1,192 | 8 | Data start plus its memory size, including BSS |
| 1,200 | 8 | Exact byte ceiling from configuration offset 232 |
| 1,280 | 128 | Original singleton immutable memory policy |

All remaining bytes, including the canonical state at offset 752, stay
unchanged. The original provider separately preserves `end_data` based on
`p_filesz`, so initialized data and BSS remain distinct. No fallible admission
step follows successful policy initialization. The pinned layout bounds all
subsequent reads, additions and stores.

## Source and native qualification

The author pins the original configuration, shared configuration, memory
policy and prepared caller. It preserves the original configuration geometry,
empty-range scan and byte helpers under distinct internal names. The complete
new source is 20,762 bytes.

The source campaign executes the new ordinary source with a modeled imported
policy. It includes 264 complete-root cases and four additional full-width
private-result probes. It is recorded separately from native execution.

The native builder compiles seven two-object graphs: the correct composition,
five separately compiled wrong implementations, and one provider that returns
`2^32` on an ELF refusal to probe full-width propagation. Each object is
compiled twice with an empty `PATH`. Every graph binds two objects, three ABI
records and one external call relocation through the existing native prelink
gate. The original complete-text, executable-segment and transitive-stack
checks remain enabled; 28 compiler invocations passed with a maximum required
stack of 47,104 / 65,536 bytes.

The ordinary call campaign checks full buffers, all configuration bytes,
ELF headers and file/BSS distinctions, cold-region boundaries, protected ELF
pages, exact-end guard pages, invalid-shape NULL pointers and retained
initialization refusal. It journals each attempted call, known return and
complete observation separately. Its saved replay reconstructs the full
ordered case inventory and rechecks every complete root against the independent
byte-level model. It performs no new target calls.

The completed campaign records 821 attempted calls, 821 known returns and
821 complete observations: 815 calls to the correct graph, including six
protected/NULL calls; five detected compiled wrong controls; and one actual
`2^32` provider-status probe with complete root preservation. Independent saved
replay passed. The [complete retained capsule](../validation/native-disk-init-brk-boot-prepare-v1-20270101/README.md)
contains the original inputs, compilers, objects, observations and journals.

```sh
python3 -I -S -B tools/author_disk_init_brk_boot_prepare_v1.py --check
python3 -I -S -B tests/test_disk_init_brk_boot_prepare_v1.py \
  --output /fresh/brk-boot-source.json

python3 -I -S -B tests/disk_init_brk_boot_prepare_v1_build_support.py \
  --core-compiler /qualified/profiles/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /qualified/profiles/disjoint \
  --output /fresh/brk-boot/build
python3 -I -S -B tests/test_disk_init_brk_boot_prepare_v1.py \
  --build-report /fresh/brk-boot/build/report.json \
  --output /fresh/brk-boot/host
python3 -I -S -B tests/test_disk_init_brk_boot_prepare_v1.py \
  --replay-report /fresh/brk-boot/host/report.json
```

Each output is fresh. Saved verification requires the original source,
qualified compiler profiles and artifact identities to remain available.

## Final caller boundary

The function validates the supplied ELF layout and the complete configured
header. Physical address fields inside a header do not by themselves prove
that the caller passed the actual accepted boot-image owner or the actual
system allocation. That custody belongs to the eventual cold caller and final
image verification.

This ordinary component does not install syscall 12, allocate or zero physical
pages, execute a privileged terminal, alter active mappings, prove a complete
runtime call stack or activate the prepared shared VM coordinator. Those
composition gates remain separate. Full Linux acceptance remains **HOLD**.
