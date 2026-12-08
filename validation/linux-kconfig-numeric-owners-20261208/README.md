# Numeric Kconfig owner boundaries and independent CI verification

Implementation commit: `ed267ba2fe46cce654a2d7428c37bc23ff5d1b1b`, based on
`02e08c23230ca3729edde4ef08d2cfddba218cca`.

Pinned Linux commit: `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
Pinned root tree: `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`.

## Reproduced defect

The canonical declaration inventory already admitted digit-leading simple
names, and an independent byte-token scan matched all 22,673 declaration
rows. There are 85 digit-leading declarations in the 1,942 selected Kconfig
paths. The older property-owner classifier still required a letter or
underscore at the start of the name. Skipping a numeric declaration could
leave a preceding declaration active.

For example, immutable `arch/alpha/Kconfig`, blob
`e53ef2d88463600667eea3e756cea96c3b4802df`, declares `config ALPHA` on line 2
and `config 64BIT` on line 56. The property on line 57 was attributed to
`ALPHA` at line 2. Its correct bounded lexical candidate is `64BIT` at
line 56. Similar cases affected 132 annotations: 89 retained an earlier
owner, and 43 remained unbound.

The old CI oracle checked whether the supplied earlier declaration existed;
it did not independently check the latest applicable declaration window.
It therefore accepted all the erroneous annotations. Once the producer was
corrected, the old CI's alphabetic-only regex rejected the now-correct
`config 64BIT` annotation. Both behaviors are retained as actual executions,
not inferred from the regex.

## Exact red and green results

| Executed check | Exit | Observed result |
| --- | ---: | --- |
| Original relation CI oracle, original pinned rows | 0 | PASS, 51,158 rows |
| Original scope CI oracle, original annotations | 0 | Accepted the erroneous annotations |
| New independent oracle, original annotations | 2 | FAIL, exactly 132 mismatches |
| New adversarial producer fixtures, original classifier | 1 | Three failures among six tests |
| Corrected classifier, same producer fixtures | 0 | All six tests pass |
| Independent-oracle fixtures | 0 | All three tests pass |
| Original scope CI oracle, corrected annotations | 1 | Rejected `config 64BIT` on line 56 |
| Corrected scope CI oracle, corrected annotations | 0 | PASS |
| New independent oracle, corrected annotations | 0 | PASS, zero mismatches |

The new independent verifier tokenizes the existing simple-word physical-line
contract and builds declaration/boundary event windows. It imports neither
the producing classifier nor its declaration regex. Shared tree-verification
code is used only to bind the complete path ledger to the pinned root; all
selected Kconfig blob contents are independently rehashed.

The tests cover consecutive numeric, ordinary and `menuconfig` declarations;
a numeric first declaration; misleading help-text declarations and comments;
structural/include boundaries; continuations and mixed indentation. They
also reject a previous existing owner, an earlier occurrence of the same
owner, and omitted numeric canonical rows after the ledger hash and counts
have been updated.

## Preserved records and scope

All **51,158** original relation rows retain their raw bytes, paths, object
IDs, source positions, operands and order. The **22,673** canonical
declaration rows are unchanged. Only 132 scope annotations change. Candidate
statuses move from 50,599 scoped / 508 unbound / 51 help-text to 50,642 scoped /
465 unbound / 51 help-text. The relation-row SHA-256 remains
`8c8d121e313bf2f725e168854db89952985ef71e8e4a387cb1d30f3276b33b56`.

Scope ledger hashes:

- Before: `236acc61674e878aeee64d3752b289035513acc038bba73a92c87d083138c72a`.
- After: `b7814ddc96f0d95cd83417d2ba6e384056b30445a7f7e0112e1f7389f464dfed`.

Canonical declaration SHA-256 remains
`9d2072c2a8f35dbb8d36bcb117e149f07ae9f3af144948c6e88bcd76be350f3a`.
Existing help-text and `RV_MON_%%MODEL_NAME_UP%%` prefix candidates remain
retained; this checkpoint does not reclassify or resolve them. The raw-byte
indentation, help and structural-boundary limitations of the bounded
classifier remain. No include expansion, macro expansion, config
satisfiability, semantic ownership or reachability is established.

No acceptance gate or runtime implementation coverage is changed.
`inventory_complete=false`, `linux_full_rewrite_complete=false`, and
`guest_executions=0` remain explicit. The remote workflow as a whole is not
claimed to have run; the relevant original and corrected CI blocks were
executed locally against the immutable pinned objects.

## Evidence and replay

`evidence.tar.xz` retains the source snapshots before and after the fix,
all 1,938 distinct Kconfig blobs in Git batch format, the raw pinned commit,
the upstream Kconfig lexer source, shared canonical and relation ledgers,
both complete scope ledgers, exact mismatch records, and actual stdout/stderr
for red and green executions. `member-sha256.json` binds every uncompressed
member; `receipt.json` binds the archive. Every member was re-read and hashed
after packaging.

Run the retained-object replay from a workspace with Python and Git installed:

```sh
python3 -I -B validation/linux-kconfig-numeric-owners-20261208/replay.py \
  --work-root build/kconfig-oracle-replay
```

The replay materializes only frozen Python source files under the requested
workspace build directory. It verifies archive members, raw commit
and blob object hashes, reconstructs all 6,285 tree objects, regenerates both
complete scope ledgers byte-for-byte with the frozen old/new classifiers,
and reproduces the independent 132-to-zero mismatch result. It does not claim
to rerun a remote workflow or evaluate Kconfig.

To rerun the live checks against the exact pinned checkout and an existing
canonical inventory:

```sh
python3 -I -B tests/test_linux_kconfig_scoped.py
python3 -I -B tests/test_linux_kconfig_scope_oracle.py
python3 -I -B tools/linux_kconfig_relations.py \
  --repo /path/to/pinned-linux --lock compatibility/linux-source-lock.json \
  --out build/linux-inventory
python3 -I -B tools/linux_kconfig_scoped.py \
  --repo /path/to/pinned-linux --lock compatibility/linux-source-lock.json \
  --out build/linux-inventory
python3 -I -B tools/linux_kconfig_scope_oracle.py \
  --repo /path/to/pinned-linux --lock compatibility/linux-source-lock.json \
  --inventory build/linux-inventory \
  --out build/linux-inventory/kconfig-independent-scope-report.json
```
