# Exec context freshness after six-frame reservation

The new ordinary HIA component compares the complete live context with the prepared before-context, substituting only the authoritative lease's after-PMM snapshot for the official metadata interval. This admits the allocator's legitimate change while rejecting unrelated changes to the transaction. The component is read-only and does not change a lease phase or publish the prepared context.

## Interface and refusal order

```text
native_disk_init_exec_live_context_v1(
    current_path_reserve_status: u64,
    live_context: readbuf[122880],
    workspace: readbuf[522800]
) -> u64
```

The scalar and two descriptors occupy five machine argument words. Both roots must remain resident, stable, disjoint and exclusively owned. The scalar is the full current return from the actual [prepare/reserve/bind caller](disk-init-exec-path-reserve-v1.md), operating on this same authoritative workspace. A saved status or READY observation does not substitute for that call.

Exact descriptor sizes are checked before payload access; invalid sizes return unsigned -22. A nonzero current status is consumed next: negative 64-bit values are forwarded unchanged, and unexpected positive values return unsigned -71. Neither path reads a payload. With current status zero, the authoritative lease must remain PRIVATE_READY (1), otherwise the result is unsigned -16.

Fixed lease, binder, transaction-observation and packet fields are then checked, including the successful called mask and zero producer results. These observations support the current-call binding; they do not establish another owner. The checker compares three complete 4096-byte snapshot relations:

| Authoritative workspace interval | Required matching interval |
| --- | --- |
| Lease before [12288,16384) | Packet before-context PMM [280512,284608) |
| Lease before [12288,16384) | Binder comparison copy [49152,53248) |
| Lease after [16384,20480) | Binder comparison copy [53248,57344) |

The complete original `kp_context_preserved` helper then checks the packet's before/after preservation contract. Finally, 15360 eight-byte comparisons cover all 122880 live context bytes. Inconsistent headers, snapshots or preserved packet bytes return unsigned -5; a changed live context returns unsigned -11.

## Exact context mapping

The packet starts at workspace offset 132096. Its before-context starts at 276416 and its after-context starts at 399296.

| Live context interval | Expected current bytes |
| --- | --- |
| [0,4096) | Same interval in packet.before |
| [4096,8192) | Authoritative lease.after at workspace [16384,20480) |
| [8192,122880) | Same interval in packet.before |

The pool, paging claim, anonymous owner and other preserved state must therefore still match the prepared before-context. Only the reservation's official PMM metadata is substituted.

The retained packet helper compares before and after on [0,70112), [70880,79112), [79136,119040) and [119104,122880). The complementary intervals are [70112,70880), [79112,79136) and [119040,119104), totaling 856 bytes. These are the existing packet's permitted canonical publication fragments. The old after-context still contains old PMM metadata, so copying the complete after-context would discard the new allocation.

## Actual source and native qualification

The generator retains `kp_read`, `kp_match` and `kp_context_preserved` byte-for-byte from `src/disk_init_exec_commit_prepare_v1.hepta`, SHA-256 `44b14bd7e0155040e12798e581f277f147c4bd6217d524ce11c21571600e00bb`. There are seven functions, one export, no imports and no write effect.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 15313 | `a2813a1dec9dc2f52b0cc5382f12866d35d5b3efb8738e09f29374891c36112e` |
| Object | 15688 | `8d48b793b993a19fb5c97cc954bb4ba899dc0a493d7c3a5520630367ebf3569d` |
| Shared library | 25840 | `13aef12047e64573384c7f59d8cdb200244408765dc53e0b0622c9b346e0dbb3` |

The original qualified disjoint compiler `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07` compiled the correct source twice through stdin with an empty PATH. Outputs were identical, and the original object reader accepted the five-word read-only ordinary ABI. Object and library contain the same complete 14575-byte text, SHA-256 `9c2c1da2aaef3e71875a17261ec0977047d3b20c3c25c05e8c76aa5f1a6319e8`, one public export and no unresolved symbols.

The actual native test passed 837 calls using explicit synthetic context-boundary fixtures and an independent Python byte-slice expectation. Coverage includes 633 live-byte perturbations, both ends of every preserved/publication interval, full-width statuses, phase/header corruption, the three snapshot relations and allowed private staged changes. Every normal call uses read-only mprotect mappings and compares complete input bytes and mapping guards. Status and shape refusal controls use PROT_NONE mappings to detect premature payload access.

Two separately compiled wrong sources were executed by the same test. Mapping current PMM to the old packet snapshot was rejected on the first call. Replacing the freshness helper with constant true was rejected on the second. Those three wrong-subject calls are separate from the 837 correct calls. There were six actual compiler invocations: two correct and four control compiles. Author, builder and native driver each refused both Python -O and -OO, for six optimization refusals.

## Reproduction and remaining integration

Use the original qualified compiler and validator source root as explicit inputs, and fresh output directories outside the repository:

```sh
python3 -B tools/author_disk_init_exec_live_context_v1.py --check
python3 -I -S -B tools/build_disk_init_exec_live_context_v1.py \
  --compiler-dir /absolute/qualified/profiles/disjoint \
  --qualification-root /absolute/original/qualification-repository \
  --output /tmp/heptakernel-live-context-build
python3 -I -S -B tests/test_disk_init_exec_live_context_v1.py \
  --library /tmp/heptakernel-live-context-build/exec-live-context.so \
  --output /tmp/heptakernel-live-context-native
```

Sources, actual compiler input/output, object/library bytes, original qualification inputs, native observations, wrong-source results and process records are retained in `validation/disk-init-exec-live-context-native-v1-20261231/`.

A zero result means this context boundary matched during the required exclusive lifetime. Full packet and six-frame admission still belongs to the original producers. The original reserve handoff must revalidate the actual pool, official metadata and same authoritative lease. Raw-frame freshness, shadow-table ownership, physical materialization, hardware publication, translation invalidation and old-image retirement remain separate integration work. This component makes zero physical-frame accesses, guest executions or hardware publications and does not alter the default runtime.
