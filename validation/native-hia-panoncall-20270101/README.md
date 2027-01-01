# Prepared anonymous-init caller: native release evidence

The isolated HIA profile admits the complete 45-byte prepared initializer name
and its original six-word borrowed-view ABI. The implementation and its runtime
boundary are described in [the component document](../../docs/native-hia-panoncall.md).

## Actual results

Both the candidate and the fresh released construction passed. Each produced
four identical 881,870-byte native compiler images and two identical bridge
images. Each qualified 141 invalid-source refusals, 16 capacity-boundary
compilations, 33 structural mutation refusals, six byte-identical existing
profile objects and 16 native arithmetic transport calls. Fifty-two of the
source refusals specifically exercise all name bytes and lengths. Actual
privileged initializer calls and guest executions are zero.

The released lock is exactly the candidate's native-generated lock. Independent
saved validation passed with compiler execution, subprocesses, dynamic loads
and forks forbidden. Eight optimized Python entry attempts were rejected
before any output or source/lock changes.

## Retained files

- `evidence.tar.xz`: 6,215,696 bytes; SHA-256 `04c7631bbcf4fe156a65a14b6ea2c352f5c45909ece4bd1ea192ce3733046c33`.
- `manifest.json`: 4,263 archive members and 167,849,961 payload bytes, each bound
  to its original path, byte length, mode and SHA-256; every member was read back.
- `first-attempt-report.json`: the original failed attempt, stopped before new
  compiler execution because the minimal restored Disjoint producer lacked its
  authoring-layout report.
- `candidate-report.json` and `released-report.json`: complete original reports.
- `saved-validation.json`: independent data-only validation of the released tree.
- `optimization-controls.json`: eight original refusal commands and observations.
- `check-evidence.py`: complete byte/mode verification and optional fresh extraction.

The archive includes the failed and successful construction trees, exact
compiler sources and executables, all qualification input/output pairs,
transport observations, original selected producer closures, the fresh original
Disjoint reconstruction, and the pinned Hepta authoring file contents. It also
preserves process stdout/stderr and all recorded source identities. The original
failed attempt has not been rewritten into a successful run.

## Verification

```sh
python3 -I -S -B validation/native-hia-panoncall-20270101/check-evidence.py
python3 -I -S -B validation/native-hia-panoncall-20270101/check-evidence.py \
  --extract-fresh /fresh/panoncall-evidence
```

These commands execute no compiler, subject or guest. Extraction never rewrites
historical absolute-path fields. The released profile can be validated from
`/fresh/panoncall-evidence/released` through the current repository's unchanged
`bootstrap_hia_panoncall.validate_compiler` with the committed release lock.
Native reconstruction still requires the actual pinned clean Git checkout;
the archived authoring content is evidence, not a fabricated Git identity.

The compiler release does not adopt a default kernel or close final-image,
physical-ownership, guest or full Linux obligations. Full acceptance remains
**HOLD**.
