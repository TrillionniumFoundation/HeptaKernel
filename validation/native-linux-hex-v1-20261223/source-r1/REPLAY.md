# Hex59 SOURCE evidence replay

This directory records the actual single PREP / single SOURCE run and the exact source inputs published in checkpoint 233. `root-result.json` states the qualified scope; `root-row-map.json` maps every retained original identity to its complete public representation and path; `root-final.json` binds the two objects. Canonical source paths are also listed in the row map. Hashes refer to complete bytes, including original whitespace and final newlines.

## Reconstruct the inputs

1. Read each `objects_by_original_git` entry from the row map and verify the complete public object against its `identity` (byte count, SHA256 and Git blob id). A reused path is an existing exact object verified on the recorded base tree, not an inferred dependency.
2. For `exact_original`, the public bytes are the original bytes. For a reversible projection, use the pinned lexical projector and the recorded private-slot bindings, restore the entire original text and check `original_identity`. Do not replace pre-existing literal slot markers in an object that is already marked `exact_original`.
3. Use the complete core bundle and manifest to bind all 59 canonical inputs. The bundle includes all source texts, while the manifest retains individual modes, byte counts and identities. The shared lock is unchanged. The root's canonical preimage review and the final publication checks cover the existing base tree.
4. Rebuild each static input map in the exact role order specified by its frozen index. Restore projected reader code before evaluating it. The core, outer, PREP-reader and SOURCE-reader checks compare their complete nested results with the pinned expected objects, including negative-case results and whole-parent inverses.

## Inspect actual PREP and SOURCE

Read the complete PREP and SOURCE collector indexes. Every original-file capsule includes the actual metadata and read replies and enough information to restore the entire original UTF8 text. Binary pages are fixed to the recorded version and offsets. The text-batch capsule contains one actual batch response and explicit file-index extraction pointers; those pointers must not be mistaken for separately read file bodies.

The pinned actual-binary reader and the exact batch reader verify the metadata numeric lexemes, original request/response identities, versions, modes, complete body identity and EOF. The empty inner stdout has no binary page. The process verifier binds the exact root-issued request/start, all durable files, the terminal status, complete stdout/stderr and the original directory listing. The collection preserves omitted optional settings and actual permissions.

Invoke the unchanged actual PREP reader with its frozen inputs and the restored actual PREP outputs. Invoke `verifyHexSource20(I, r, t, s, preparedInputs, prepReview)` using the complete actual SOURCE report, output-text map, selection and PREP qualification inputs. The fifth argument is the complete parsed inputs object, including schema, root and files; it is not the `files` array alone. The actual functional result is compared in full, not just by test counts. Each reader's own index and retained source define the complete argument contract.

The root SOURCE qualification retains all 132 functional checks, all process and authority checks, the exact batch manifest adaptation and the 69 raw-metadata checks. Deliberate nonreturns preserve their actual load/store effects and contribute to the aggregate counters.

## Original Git records and finite boundaries

Use the pinned factor/restore helper to restore the 31 PREP and 28 SOURCE original Git replies against their complete retained input texts. Verify the whole original response identities and exact CREATE/GET targets and content. Preserve the stated request provenance: PREP's 28 collector request serializations are reconstructed and identity-checked; its three root GET requests and SOURCE's 28 requests are actual saved strings. The optional PREP final CREATE failure is retained separately and is not treated as a successful object.

The capture indexes terminate at their declared finite boundary. An index cannot recursively contain the original response that created itself. The later publication receipt is separate evidence of the main update. These original records do not claim a raw network-wire capture.

## Reproduction boundary

The six raw JSONL streams are still marked as awaiting independent full-body archive capture in this checkpoint. Metadata and producer-reported body identities cannot substitute for those complete bodies. The following archive checkpoint can bind and publish the existing data without reissuing PREP or SOURCE.

Recorded producer jobs must not be automatically retried while replaying evidence. A new experiment requires a new workspace and an explicit, separately recorded run. Native and guest routes are outside this SOURCE qualification. Global Linux completion gates remain unchanged.
