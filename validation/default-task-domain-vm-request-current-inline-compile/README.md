# Request compile workflow: current-admission and state-source synchronization

This is an author self-review of source-only consistency changes on `e24f3094696392fa97be507f46ecdb2b0f86bb72`. The candidate updates only the request compile workflow and compile document, plus this evidence directory. It runs no workflow, compiler, model, native subject or guest and moves no ref.

## Required current contract

The request HIA is unchanged from `9726106830fbcdc3d931703d1925fb502038332d` and the strict builder/ABI are unchanged from e24f. There are 30 complete caller functions, including 26 newly authored functions and four exact inherited helpers. The removed private current-admission wrapper is inlined completely at two public sites. Therefore the real caller has three relocations and the five-object graph has seven. The 16 ABI records, 11 exports, 5,280 metadata bytes, 24 subject-object compiles, five original native-gate executions, capacity24 and all eleven fixed stack proofs retain their existing definitions.

The selected state source is `0f8b2e542eb958eb33d24d528136b3b5aff5cc5c`, with the matching strict builder from `63bff1f081bc382377c802db3092269a0fcb4220`. It has twenty newly authored functions. The workflow checks the actual state source/ABI against the request builder pins and its full check/stage reconstruction proof. It explicitly records that no historical f37 state-object identity is claimed. Both final providers and their fresh independent reference objects still require complete byte equality.

## Exact workflow changes

Of the six original static steps, the first five are byte-identical. Only the sixth, final same-HEAD reread/receipt step changes. The always-preserve and upload steps are also byte-identical. Events, branch guard, permissions, concurrency, runner, timeouts, checkout pins, tool setup and all command arguments remain unchanged.

Within the final step, six exact substitutions are recorded in report.json:

1. Caller source-function count becomes 26. The new complete inline proof is checked, including 28 preserved bodies, both 220-to-289-byte sequences, exact full bed2 reconstruction and the actual 3/7 call-site inventory.
2. State source-function count becomes 20. Current source identity, full state predecessor/candidate reconstruction, 28/3/2/3 function classification, nine exact moved fragments and preserved init/owner-call semantics are checked.
3. The actual graph gate expects 7 relocations.
4. The printed graph receipt records 7 relocations.
5. The request receipt separates the current reduction proof from the complete prior reduction proof.
6. The state receipt records its current reconstruction and explicit preservation basis.

The entire original 1,131-byte historical request assertion segment remains byte-identical, now applied to `current_reduction['prior_complete_reduction_binding']`. Its SHA-256 is `600e9356c44d692dc5228229ce012686b652588af585761d4d8e78e21b80e594`. The builder's original full historical guard remains active on reconstructed exact bed2 source, as recorded in the parent evidence.

The report includes each complete step's before/after byte count, SHA-256 and Git blob-formula identity, every exact source replacement, and a successful whole-file inverse back to the unchanged predecessor. Compile-document edits are likewise fully reversible and replace only current identities, counts and provenance statements; historical identities remain attributed to their original sources.

## Execution boundary

This candidate requires root integration of the matching state HIA, ABI and strict builder before it can pass source binding. No passing native bound or execution result is inferred from the source refactor. Python AST, YAML and bash validation have not been executed by this author. The candidate is ready for root's independent source review and any subsequently authorized build; original stack and whole-object gates remain enforced.
