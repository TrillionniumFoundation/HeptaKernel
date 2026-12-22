# Combined directory FD guest qualification

Fresh execution and independent saved verification pass in the new unified cohort, based on main commit 5221dd884bb907741b63c73abfa0c52c34668330. Earlier main R1–R4 and independent R1/R2 evidence stays unchanged.

| Actual operation | Fresh | Saved |
| --- | ---: | ---: |
| Subject compiler processes | 12 | 0 |
| Core gate compiler processes | 1 | 0 |
| Native admission calls | 1 | 1 |
| New guest boots | 12 | 0 |
| New directory owner entries | 332 | 0 |
| Privileged snapshots | 12 | 0 |
| Sector completions | 147,464 | 0 |

Saved verification re-observes the original 12 traces, 332 owner entries and 2,718 complete directory records. It launches no new guest or owner call.

Both original 40-call histories remain intact: regular-file replacement, dup2/dup3, CLOEXEC, independent open, shared cursor, tombstones, final close, reuse and continuously retained output. Four additional histories fully walk three block-size images and the complete 1 MiB directory with 1,026 records. Every history runs on PC and Q35. The original plan, canonical initializer and object validator are unchanged; a pure comparison also checks all 80 original reference states and outputs.

The campaign compares 443,615,744 context bytes and 1,359,872 output bytes, plus whole images, all native text, guards and request plans. Nine trace refusal controls pass. Six new linked ELF64 images each receive a complete stack proof over four roots: 182 functions, 39,169 reachable instructions, an 18,360-byte native chain and a 22,544-byte requirement with caller, guard and reserve within 262,144 bytes.

The fixed closure contains 97 inputs. HIA implementation sources, compiler locks, Make variable interface and default selection stay unchanged. Version-two traces add the actual snapshot pre-call stack pointer.

## Complete increment and exact stable-tool dependency

raw-evidence.tar.xz contains all new sources, original commands and streams, twelve raw traces, admission/object/ELF outputs, full proofs, fresh/saved reports and preflight. manifest.json binds every member to its original absolute path, size, mode and SHA256. readback.json records complete archive and original-file checks. Archive PASS does not replace execution PASS.

The stable tool closure is already published in commit 5221dd88 at validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2. Concatenate its three original parts and verify the complete 24,656,740-byte stream with SHA256 5cb1129133fba5adec971ff8be7b83071876aec6996eeed768d42c5da793280e. Each of 222 private compiler/QEMU files is bound by base member, old path, new path, size, mode and SHA256 in base_tool_dependency; both copies were compared completely. Restore the listed bytes at each new path before replay. No receipt is rewritten or relabeled.

Pure review may call verify_objects, verify_case_build and support.observe through this cohort's own modules. saved_verify and admit_objects execute the native gate.

This qualifies an isolated resident owner/device composition. CPL3 routing, faultable user copying, concurrent ownership, 327-page adoption, default-runtime integration and full Linux acceptance remain separate open gates.
