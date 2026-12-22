# 327-page source inventory correction

This note corrects the scope of the earlier source inventories. It does not rewrite any historical report, execution log, compiler result, linked image, or native observation.

## Exact omitted inputs

The original `tests/directory_workspace327_build_support.py` inventory did not name three files that `tools/author_directory_workspace327.py` reads and checks against fixed hashes. Its successful author checks and its declared source snapshot therefore have different scopes: the former reads the original files; the latter is insufficient to restore those reads independently.

| Published input | Bytes | SHA-256 | Git blob |
| --- | ---: | --- | --- |
| `src/default_task_workspace_activation.hepta` | 13,716 | `a9a536784cf4159254f2b48d33b8316c993c6cd6b0fd4147f28c99ad5672c8ba` | `630388ece2e0ca4905d63614df19a30bb529be18` |
| `src/disk_init_workspace_claim.hepta` | 6,898 | `3799876670c77450730976724b07264edb9110936febd35b51e2bc5ddaf39f7a` | `ffc14cc6986a51b06740d088f57ba00373692f2f` |
| `compatibility/disk-init-workspace-claim-abi.json` | 2,631 | `22238b75864ec525124a2ffbfe339d5ec9c4618b6fe2c2baaffd1634dd5bd7dd` | `cc66e9c686d7889a36702dee5bd09c39d7ae887a` |

The new retirement builder adds every original path in `initial.author.SPECS` and `initial.author.ABI_PINS` to its own source inventory. It retains the original author checks. Its native inventory has 242 inputs and its observer inventory has 266 inputs. A dedicated source test checks that both complete sets of original author inputs are present. The three files above are included byte for byte in the new evidence; they are not newly generated replacements.

## Applicability

| Historical cohort | Preserved evidence | Correct scope |
| --- | --- | --- |
| Published seven-object 327-page native R3 | 10,887 live observations, 10,887 saved observations, and the 243 listed source records remain the original records. | The listed inventory is not an exhaustive independent-restoration closure for every input read by the original author verifier. It needs the three original inputs above before independent restoration can claim that scope. |
| Eight-object retirement graph R1 | The original 239 listed inputs, 34 compiler processes, six native gate calls, linked text, relocations, and measured standalone stack record remain unchanged. It executed no subject entry. | Its new builder inherited the same inventory omission. It is retained as an earlier diagnostic graph, not substituted for the fresh corrected graph. |
| Retirement source checkpoint with 225 listed inputs | Its ten source controls and two unlinked original-tool compiler results remain unchanged. | The recorded diagnostic driver calls its dedicated retirement author and tool loader. It does not run the inherited full 327-page native graph verifier. The 225-item list must not be advertised as an exhaustive closure for a later invocation of that inherited verifier. |
| Lease source checkpoint with 226 listed inputs | Its sixteen source/model controls and two unlinked original-tool compiler results remain unchanged. | The same distinction applies: its recorded dedicated author/tool diagnostic is preserved, while reuse of inherited full graph validators requires their complete inputs. No privileged or guest execution was claimed. |

The last two statements describe the recorded scripts and their inspected call paths. They are not an operating-system trace of every opened file, and do not expand their diagnostic scope.

## Fresh execution lineage

The corrected source cohort is frozen separately from the original R1 source and report. Its preflight passed with the 242/266 inventories. Its first new graph attempt (`closed-graph-r2`) failed in the unchanged stack decoder when the default temporary filesystem returned `OSError(122, 'Disk quota exceeded')`. The failed report and original streams remain intact. It produced six subject compiler outputs, three original gate compiler outputs, and three successful original native gate receipts before that failure; it executed zero subject entries.

An independent four-MiB probe reproduced the default `/tmp` write refusal and verified a private `/home/qq` temporary directory by full write, `fsync`, and byte-for-byte readback. A new output directory (`closed-graph-r3`) uses an explicit `TMPDIR` before Python starts. It runs the same frozen builder and original verifiers. Its eventual build, live, and saved statuses are reported separately in the new campaign records; this note does not predict their outcome.

No old report is patched to add the three paths, no old execution is reclassified as a new execution, and no ordinary native result establishes actual two-root loader retirement, privileged activation, lease adoption, or default-runtime acceptance.
