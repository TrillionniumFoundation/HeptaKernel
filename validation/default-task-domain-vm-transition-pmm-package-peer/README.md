# Independent peer: transition PMM-path package

No definite source blocker was found in package `eba8e9d4cf5e5ff10b74ca6ebe5066a29e94ce12` or its author evidence `ef340bd6bc7c87ba54ed0ac00b78315b81f9d918`. This is an independent source review by `ci_validation_review`; the package was authored by `kernel_gap_review`. It grants no execution qualification.

## Exact production inputs

| File | Bytes | SHA-256 |
|---|---:|---|
| `.github/workflows/native-default-task-domain-vm-transition-compile.yml` | 61487 | `4cf252728dae7a7f9a15c2473f3cd7ed921dc8496cbe9c427faa00a827eabcbe` |
| `compatibility/default-task-domain-vm-transition-abi.json` | 110902 | `55947cc10360048a93446e0ae617247dace81f06b0ab666a946e12c02b6f9073` |
| `docs/native-default-task-domain-vm-transition-compile.md` | 29301 | `da45a1dfe9b08ad02b52130ff0e4c3d6d7c7ac3091968648123fbb07e67e1767` |
| `docs/native-default-task-domain-vm-transition.md` | 40974 | `dc6f7f14df5848bec3b80ae9359073184efb52e6166ad44502d2a024997d85f9` |
| `src/default_task_domain_vm_transition.hepta` | 79802 | `0b66028cf34a63424274d0ac76aa1037d9e9e4baedd7f5a555cb9616fb132a64` |
| `tests/default_task_domain_vm_transition_build_support.py` | 93726 | `c7fec6229affcacbf002a04fb1ab02b932be12fd158a72b8dd4e2bcf03e8ff11` |

The candidate HIA is exactly the 047 source independently reviewed in `5b5b7722b54820f1dbcef591d743ec118e718eda`.

## Historical and current contracts

Using the ABI's complete four old bodies and five added-function identities, this review independently reconstructed all 77,776 bytes of c14 and then all 79,802 bytes of the candidate. Both directions match the real source bytes, SHA-256 and Git blob. The reconstructed old source matches all 54 old nonderived and twelve derived identities; the new source independently matches all 59 current nonderived and twelve derived identities. The old 47 preserved-body records are evaluated against the reconstructed predecessor, while all 62 currently preserved bodies match both sources.

All 21 untouched top-level ABI values are identical as raw JSON text, including complete roots, proposal, errors, graph, policy and historical contracts. This avoids numeric reserialization. The author's two evidence files agree with the six complete production-file identities and every changed/added/preserved function record.

The ABI's 1,664-byte after-PMM fragment excludes the final newline/end terminator. The earlier HIA peer's 1,669-byte reconstruction tail includes it. These are consistent boundaries around the same exact original fragment.

## Strict builder

All 27 unaffected builder functions remain byte-identical. Only `source_binding`, two current file pins and the new `pmm_path_restructuring_binding` differ. Eight explicit inverse edits recover the original complete `source_binding`; removing the added function and restoring the two pins recovers the entire old 80,798-byte builder.

The new gate requires complete backward and forward reconstruction, the old and current function sets, source body identities, actual seven import sites and phase sequence. It does not bypass the original compile, object, linker, gate, source/artifact or stack checks. The unchanged inventory retains 44 distinct object compile output pairs, eight original gates and all fifteen complete export analyses. The unchanged stack policy is `3 * (C + 8) + 4096 <= 65536`, with aggregate rejection only after recording every export attempt.

## Workflow and next host baseline

Seven of eight named steps and all three checkout steps remain identical. Only the final same-HEAD receipt step changes. Six explicit inverse text edits reproduce the entire original workflow; triggers, permissions, timeouts, commands and failure artifact preservation do not change.

The ordinary host workflow must take its six complete static blocks from this package. The first five remain exact; the sixth is now **45,246 bytes**, SHA-256 `baf44425331004c2d33e9c12edc02f148ecda60a18ed437c4e4869f0747039d9`. Its added checks bind the current source/ABI and keep the reconstructed 66-function history separate from the 71-function candidate.

`host-static-baseline.json` stores all six complete new blocks and both old/new identities. Applying only those replacements to the prior b30 host workflow gives 94086 bytes, SHA-256 `64daa980c9406db7574d5188bb1ff16d4e022492174ae922dea67ad0c243d17e`; every byte outside the six blocks remains identical. This is an integration recipe, not a runnable qualification. Final production/model identity synchronization and eight actual object pins are still required. No old object hash may fill a pending pin.

## Scope

The root-reported efcb C=22,136/C=22,168 failure remains a failure of c14. This review does not independently remeasure that run. The new package still has unknown C, unknown final object hashes and eight PENDING host pins. Historical MODEL_ONLY_PASS and ordinary-native results keep their original sources.

The review performed no Python, AST, compiler, model campaign, native subject or guest execution, and moved no ref. The only computations were hosted JavaScript source/hash comparisons and manual review.
