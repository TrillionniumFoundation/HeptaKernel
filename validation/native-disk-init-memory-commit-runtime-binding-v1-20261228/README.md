# Cold memory-commit runtime binding v1

The actual two-image binding campaign passed 176 refusal controls: 150 mutations of one image and 26 matching mutations of both images. The original ELF files retained their complete bytes, SHA-256 values and remote file versions throughout the campaign.

This qualification covers the cold startup owner that calls the retained memory admission graph and publishes phase 2 only on a complete u64 success result. It binds the actual 184240-byte startup allocation, the retained 122880-byte context, the two configuration owners, the original namespaces, all native call sites, the borrowed roots and the four active stack regions.

## Original machine artifacts

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| guest.elf | 2543080 | 95b9a074c7856b5df90c63e77562c2e1b90cf9f5b70d4c0ac68312aff6b5ea82 |
| guest32.elf | 2537556 | 37801a1cbb9b31cd7ae9309ecde7176c3abf9a777dd05adf4e32e1cef2fa5c03 |
| Final build report | 7505232 | 5c3dc502851a6d3a486f9c1dc5dcbbcf9def3cd8c43a52794a4458b2d1c10db2 |
| Actual ELF controls | 502815 | a2a7000a6af16a530b5e7f2ecc8cfc7d562c4874224728fbb46a5a9908c3524a |
| Original execution receipt | 2372845 | 7b33fee8ea47706053994d7311edf69bbfc006fc63657278363df3db4c290196 |

The control job is `1a2bc42e114-49c7-7233`; its authoritative terminal state is succeeded, exit 0, with complete durable output. The complete original reports are preserved inside the archive, including their original absolute paths.

## Preserved payload

The archive has 820 regular members containing 540977369 payload bytes. It preserves 604 frozen repository sources, both original ELF files, the build and control reports, the complete receipt, the source/data preflight reports, and 202 complete mutant ELF payloads.

Those 202 payloads were reconstructed from the original recorded exact byte patches. Each complete reconstructed ELF matched the size and SHA-256 recorded by its actual refused invocation. The original temporary mutant files are not claimed to have been retained. Packaging invoked no compiler, native subject, guest or control verifier.

The observer's separate data qualification contributed six synthetic positive cases and 55 synthetic refusal controls. These counts remain distinct from the 176 actual ELF controls.

| Original stack prover | Required bytes | Configured bytes | Native regions |
| --- | ---: | ---: | ---: |
| Boot | 64912 | 65536 | 104 |
| Fault | 16048 | 16384 | 104 |
| Syscall exit | 172672 | 262144 | 104 |
| Callback finish | 172672 | 262144 | 104 |

All four original provers passed with their existing budgets.

## Archive and provenance

Join `.part-000`, `.part-001`, and `.part-002` in numeric order. The resulting XZ archive is exactly 2027832 bytes with SHA-256:

`7619e0f8cd4d30be747b390d48043ba0fe66c8d82a05af5720c3477b7c0209ab`

The compressed JSON manifest records every member's name, size, mode and SHA-256. The packager read every complete member back and compared it with that manifest. The index records each part's full byte identity and Git blob identity. The delivery receipt preserves the actual jobs and version-pinned transfer chunks.

An initial packaging attempt failed at a Python path-index expression after its member readback. The corrected v2 packager rebuilt and reread the complete archive in a fresh directory. Both attempts are recorded. A later remote transport stall left two completed Git blobs intact; the remaining tail and manifest were resumed directly when transport recovered.

The full baseline build artifacts and the runtime guest campaign have separate evidence packages. This bundle records zero guest boots. Full Linux acceptance remains `HOLD`.
