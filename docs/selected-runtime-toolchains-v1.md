# Selected runtime toolchain restoration

`tools/restore_hia_selected_runtime_toolchains_v1.py` restores an explicit subset of the existing released compiler closures. It uses the original v1 catalog, complete archive-member admission, regular-file writer, tree readback and read-only qualification guard. The original restorers, locks and qualification reports remain unchanged.

## Use

Run from a checkout containing the catalog's original archive, manifest and validator inputs:

```sh
python3 -I -S -B tools/restore_hia_selected_runtime_toolchains_v1.py \
  --profile core --profile kernel --profile views --profile disjoint --profile user-views \
  --output /tmp/heptakernel-selected-toolchains-new
```

The output must be a fresh absolute directory outside the checkout. Reusing an existing output fails. Selecting Core also selects views, restores the original Core bootstrap report, and invokes the existing Core+Views consumer admission.

Each selected profile receives its original complete `validate_compiler` call; Core also retains its original identity gate. The data-only guard rejects process launches, native library/function calls, writes during qualification and reads outside the checkout, restored tree or interpreter installation. The selector does not compile a compiler, compile a kernel object or execute a guest.

The selector validates **every member of each needed archive**, including members belonging to unselected profiles, before creating output. It then writes only the catalog-selected closure. Required source pins are checked before restoration and after qualification. Reports keep the original provenance distinction between release-admitted closures and complete manifest-bound qualification trees.

## Output

The report status is `SELECTED_COMPILERS_ADMITTED`. This is a selected compiler admission result. It does not qualify the whole toolchain, a runtime image or Linux behavior. Compiler paths and complete byte identities are recorded in `report.json` under `compilers`. Retained profile reports are copied byte for byte.

For the five profiles above, the frozen catalog selects 551 payload files totaling 38,272,016 bytes. The three complete source archives contain 6,931 members. Other profiles' trees are not restored.

The compiler layout is:

| Profile | Path relative to output |
| --- | --- |
| Core | `profiles/core/native-compiler-rebuilt-2` |
| Kernel | `profiles/kernel/compiler-rebuilt-2` |
| Views | `profiles/views/compiler-rebuilt-2` |
| Disjoint | `profiles/disjoint/compiler-rebuilt-2` |
| User views | `profiles/user-views/compiler-rebuilt-2` |

Pass the Core executable to `--core-compiler` and the other profiles' parent directories to the existing `--*-compiler-dir` arguments. Keep native build output separate from the restored tree.

## Verification retained here

`tests/test_hia_selected_runtime_toolchains_v1.py` uses real, small tar archives to test complete member admission, including corruption in an unselected member, duplicate names, links, traversal, modes, archive identity and selection bounds.

The evidence under `validation/selected-runtime-toolchains-v1-20261230/` retains the actual six-test run and the original five-profile restoration report, command streams, input identities and recovery receipts. The observed compiler, subject and guest invocation counts for restoration are all zero.

