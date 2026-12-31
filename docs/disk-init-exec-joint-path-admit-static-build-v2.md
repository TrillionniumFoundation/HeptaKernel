# Joined admission graph: successful fresh static build

The fresh v2 / attempt-02 build completed successfully. It replaces the private joint reservation caller with the full joined admission caller and adds the ordinary joint bound-context and live-context providers. The complete graph has 24 objects, 31 external rel32 calls and 32 exports.

The original contract-4 caller boundary and original terminal allowlist remain intact. The earlier caller is retained privately inside the new module with a complete source inverse; it is not imported through the ordinary ABI. The newly added bound-to-live edge is an ordinary five-word read-only call. The original mixed user-view reader remains strict, and the ordinary context providers are checked against their exact ordinary-only metadata and signatures.

## Actual build evidence

| Measurement | Observed result |
|---|---:|
| Original compiler calls | 48 |
| All original completed process records | 51 |
| Nonzero original process exits | 0 |
| Consumed source files | 431 |
| Build artifacts | 804 |
| Complete object count | 24 |
| External rel32 calls | 31 |
| Public exports | 32 |
| Linked ELF bytes | 791816 |
| Subject, guest and generated-library executions | 0 |

The ELF SHA256 is `16a216f604fc668e983919425fc25e75b922b3317d4a9550da57f58cc48388fb`. The admitted builder is 43558 bytes with SHA256 `8e4b40b0f12cc8404fb05f30be087b5da3af9b35f7243138bbff7fcb8f0da712`.

The [complete build capsule](../validation/exec-joint-path-admit-static-v1-20261231/build-v2/README.md) retains all original process byte streams and exits, all selected compiler payloads, all consumed source bytes, all objects and linked metadata, and the source/toolchain preflight. Its 1391 members and 57606283 payload bytes have been restored and checked completely, including recorded permissions. Both a whole XZ and the exact published parts were restored successfully.

The old v1 / attempt-01 remains UNKNOWN after the executor-key change and loss of its local directory. It was not resumed or relabeled. The successful v2 attempt is a separate, fully recorded execution.

## Qualification boundary

This change establishes a complete static compile/link result. The new independent checker source is also included; its numerical proof reports and refusal controls have their own subsequent evidence publication. Neither the old 22-object bound nor the previous six-frame or context-only bounds are imported.

No generated code was loaded or invoked. Physical frames, live page-table publication, actual syscall integration, full terminal settlement, external caller stack, interrupt/fault entry and complete Linux acceptance are not qualified by this build. No kernel stack budget or runtime default changes.
