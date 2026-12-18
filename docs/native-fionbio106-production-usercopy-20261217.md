# FIONBIO106 production usercopy binding and source freeze

The production usercopy layer now accepts the explicit106 inventory through a separate strict branch. It validates all eight inventory keys, 106 unique objects and hashes, the unchanged 77-object prefix, the original owner at index75, and the complete original and appended user-view metadata. The three owners are exactly [75, 103, 105], with sizes [6432, 1312, 1632] and offsets [0, 6432, 7744]. Their total remains9376 bytes. Existing None, TLS_GET and NONBLOCK paths retain their original assertions and behavior.

The production entry still runs its full native build verifier before the new helper. The separately callable helper binds real object and ELF bytes without implying full runtime admission. The resulting106 proof is explicitly labelled as three callers; it is never reported as the historical two-caller proof.

## Actual binding preflight

Job `1a2869d8fcd-774e-3b33` completed with exit0, durable complete output and empty stderr. It read the actual source5a native report and its preserved80/79/78/77 report chain, checking report identities and the embedded JSON against the saved bytes. It then ran the new helper on both actual linked ELF images, bound the original13 added objects in each image, and rejected23 malformed inputs including changed metadata in each of the three owners in both ELF formats.

All3,031 original frozen source files, the native report, both original images and preserved reports remained unchanged. The preflight performed zero compilations, zero guest runs and zero full-runtime verifier or linked_binding executions. Ten other original functions retain identical ASTs; the separately committed source review proves the historical linked_binding specialization remains unchanged.

An earlier remote launch, `1a2869bf2c4-774e-3b24`, returned launch_unknown and no job or workload directory was observable. Its original request digest was retired with the runtime's immutable future-launch fence. Its historical outcome remains unknown and it contributes no passing evidence. The successful52 run used a separate directory and new identity. Original start, reconciliation and fence records remain preserved.

## Reusable exact source freezer

`tools/freeze_disk_init_fionbio_source.py` verifies Git blob identities, byte lengths, modes and the runtime/native source closures. It supports direct Git metadata checking or an explicit Git-API-bound leaf manifest. Both modes identify the result as a source subset and set full_git_checkout=false.

The final executable was actually run on the frozen5a source:3,031 files,616 runtime inputs and549 native inputs. It saved and completely reread the freeze. The API-manifest execution and unique-path comparison passed. Direct full-Git mode was not executed in this preflight.

The original43 comparison attempt remains failed: its underlying freezer completed, but its outer checker compared Path ordering with relative-string ordering. Read-only comparison44 established exact equality by all unique paths and file identities. Final46 reran the actual producer and correct comparison successfully. Both failed and successful original artifacts are retained.

## Required next gate

Together with the preceding four production boot fixes, this closes the demonstrated static binding defects that blocked source5a. Source5a remains failed. The next candidate must be freshly frozen, built and independently verified before the original102 commands, FIONBIO guest histories and retained NONBLOCK histories can be accepted. Whole-Linux acceptance remains **HOLD**.
