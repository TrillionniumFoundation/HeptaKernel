# First task-pair normal CI failure — preserved

Run 49407308861 / job 152072903537 used exact source ca5fd9f78f58c36bed6f55839e30e3c70e7c0e34. Python AST and eight source-input preparations passed. All five released compiler stages, the original three-object graph (58,480 of 65,536 bytes required), and all eight complete static images passed their build stages.

Step 15 failed before the pure normal-program histories were prepared. The separate original-image verifier read the persisted JSON and rejected its complete static proof equality at image-builder line 417. The subsequent preflight and real guest matrix were skipped. This run therefore has zero new task-authority entries, zero new guests and zero completed pure model histories. It has no runtime or default wait4 qualification.

The full original decoded job log and complete run API JSON are included. Job and artifact API summaries are labelled canonical structured tool responses. The complete original Actions ZIP contains 4,008 files and is 72,934,581 bytes, SHA256 3e952f3f68ca141423c571d05221976ee5a93b81a17d7e3055852db125ecdddf. The ZIP was downloaded to a hosted file reference; its contents have not been extracted or independently recomputed while the executor is offline. This checkpoint does not claim to contain that binary archive.

## Exact source cause

The constructor inserts eight defines in its fixed source order. The proof records list(prepared.defines), preserving that order in a JSON array. The normal write_json function uses sort_keys=True, so reloading the report gives the defines dictionary sorted keys while retaining the already-saved proof array's original order. The next prove call therefore produces a different positive_boot_features array.

The proposed correction sorts only that descriptive proof field. The complete defines keys and values, generated assembly, every native object and relocation, physical binding, complete call graphs and all four stack budgets remain checked. A companion builder change verifies the actual serialized structure and reports bounded exact differences if equality still fails. No proof difference is ignored or normalized at comparison time.

This diagnosis is an independent source trace consistent with the actual failure; it is not an extracted-artifact field comparison or a successful rerun. The first failing source and raw log remain preserved. Fix qualification is pending.
