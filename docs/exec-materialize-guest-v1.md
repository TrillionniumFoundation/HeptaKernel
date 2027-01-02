# Privileged first-exec materializer guest qualification

The native guest runner executes the unchanged HIA
`native_disk_init_exec_materialize_v1` export in isolated `pc` and `q35`
QEMU guests. The assembly harness supplies controlled caller inputs and records
machine state; the separately compiled HIA object performs materialization.

## Completed checkpoint and scope

The complete local campaign reported `PASS` with:

| Evidence | Count |
| --- | ---: |
| Ordinary cases on each board | 51 |
| Ordinary guest executions | 102 |
| Successful complete eight-page copies | 10 |
| Ordinary refusals | 92 |
| Executions of four deliberately incorrect compiled objects | 8 |
| Total guest executions / native attempts | 110 / 110 |
| Native returns | 108 |
| Expected page faults from the truncated-status control | 2 |
| Fresh compiler processes | 6 |
| Independent synthetic saved-memory regression tests | 27 |

The frozen campaign report binds 318 source inputs. Its 4,526,453-byte
`report.json` has SHA-256
`6b1566ebe50727a416292b23b7023923d13423375285ab9407cc7922733e9103`.
The complete saved replay also passed all 110 cases with zero new guest
executions, subject compilations or native calls; `saved-replay.json` has SHA-256
`0168a80bc99357b7be5758be97e10b801411983a9dd6a6aad8891d8451d775e0`.

An independent [GitHub Actions campaign](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53265524405)
at commit `a4fdd6f89d65f0dce6204b6c063629704eea51c2` completed every step
successfully. It independently ran the same 110-guest matrix and six subject
compilations, passed all 27 oracle tests and zero-new-guest saved replay, and
read back all 4,206 CI archive members and 5,489 guest archive members.
Its [complete artifact](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53265524405/artifacts/18451958273)
keeps this hosted execution separate from the local checkpoint above.

The original source remains
`b8cbd6cefdfe22b1ae2ed115a341f0b91ed77392817ba84ee94a4c5b9850e7b8`.
The original compiler object is 41,704 bytes with SHA-256
`47de3f88eb6d5f941bf152a449656b125305b793348f0fdff54bd379ad5723f0`.
The linked native text contains all 41,053 original bytes. The stack analysis
reached 18 functions and 6,435 instructions: 8,184 native stack bytes plus the
8-byte return address require 28,672 bytes under the original policy, within the
65,536-byte guest stack.

The matrix includes 49 unchanged source cases, one actual-CR3 case adapted to a
valid independent bootstrap root, and one additional successful PGE-enabled
case. The original PCID model case receives no guest qualification. The unchanged
CR4 mask permits PGE.

Ordinary lease construction uses the existing reserve/handoff and PMM source
fixtures. Table-provider status, table bytes and caller provenance remain
controlled inputs. This campaign does not establish the production exec caller,
terminal publication, old address-space retirement or default-runtime adoption.
Every report retains `actual_provider_composition_qualified=false`,
`default_runtime_integrated=false` and `full_linux_acceptance=HOLD`.

## Independent saved evidence

Each guest retains all 17 frozen inputs, a complete 727,600-byte pre-call
snapshot, all 17 complete post-call regions, the 256-byte observation, raw QMP
output, parsed QMP messages and CPU diagnostics. Successful destination pages are
compared with the frozen work input, including the eighth page's last byte.
Context, work and old frames remain unchanged. Root tables permit only monotone
hardware Accessed/Dirty updates appropriate to the original present entry's
level.

The oracle checks full-width status and arguments, real mode bits, the active
CR3, the exact native call and return addresses, balanced stack pointers and
reserved observation fields. No-payload cases unmap the input page-directory
entry before calling the subject.

The four compiled controls must first fail the unchanged ordinary oracle and
then match their exact known defect:

- `skip-last-pt-word`: incorrect success on the malformed final table word,
  followed by all eight complete copies.
- `skip-last-word`: each page copies exactly its first 4,092 bytes and retains
  its original final four bytes.
- `skip-eighth-page`: seven complete copies and a completely unchanged eighth
  destination page.
- `truncate-handoff-status`: one attempt, no return, and a supervisor
  nonpresent-read page fault in the bound native text while accessing the
  unmapped input regions; all owned bytes remain unchanged apart from root A/D.

An arbitrary fault, changed argument, damaged observation or unrelated memory
write cannot count as a successful control.

Saved replay rebuilds the fixed case inventory and rechecks frozen sources,
compiler qualification, native text, ELF load ranges, the actual rel32 call,
stack bounds, QEMU closure, raw QMP/log correspondence and complete saved memory.
It performs zero new subject compilations, native calls or guest executions.
Host-side object decoding and the original fixture construction remain part of
verification.

## Reproduce the complete campaign

From the same canonical checkout and interpreter, restore the original complete
toolchains and locked QEMU to fresh directories outside the checkout:

```bash
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py --output "$toolchains"
python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py --output "$qemu"
python3 -I -S -B tests/test_exec_materialize_guest_v1_oracle.py -v
python3 -I -S -B tools/run_exec_materialize_guest_v1.py \
  --kernel-compiler-dir "$toolchains/profiles/kernel" \
  --qemu-runtime "$qemu/runtime" --output "$out"
python3 -I -S -B tools/run_exec_materialize_guest_v1.py --verify-only "$out"
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py --verify-only "$toolchains"
python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py --verify-only "$qemu"
```

Do not relocate the recorded execution directories or rewrite report paths.
`--smoke` runs only the first case on both boards and never grants complete
campaign qualification.

[The dedicated workflow](../.github/workflows/hia-exec-materialize-guest-v1.yml)
runs the full campaign and saved replay, with exact dependency paths and manual
dispatch. It preserves source/capsule originals, original restored profiles,
locked QEMU, compiler streams, images, raw dumps, failure logs and resource
receipts in fully reread archives that preserve file modes. CI results and the
saved report remain authoritative; this scope document does not turn a smoke
run, a partial artifact or synthetic tests into complete guest evidence.
