# Fixed original compilation of the two vm_stat_account snapshots

`tools/check_linux_vm_stat_account_objects.py` is a compile-only observer for
the two frozen ordinary-buffer components. This delivery contains observer
source and static validation; it does not itself establish a compiler run.
The original authored HIA, ABI, proofs, model, compiler, lock, and prior
observation functions remain unchanged.

The observer accepts a complete frozen source root, the original views
compiler directory, and a new output directory under `/tmp`:

```sh
python3 -I -S -B tools/check_linux_vm_stat_account_objects.py \
  --source-root /path/to/frozen/source \
  --views-compiler-dir /path/to/original/link-views-compiler \
  --output /tmp/heptakernel-8180-analysis/vm-stat-account-original-compile-01
```

The fixed input catalog binds 45 files, including all 33 source-delivery
files, its original manifest, source, model-driver and saved-data reviews, the actual
author and source-model reports, the original model and driver as inert
data, this document, two original observer snapshots, and the original
43-file views toolchain receipt. The catalog and observer are retained too,
giving 47 source inputs. Historical report paths are data only; the observer
reads each input through the chosen source root and its exact fixed identity.
The original source/model reports are prerequisites, not replayed campaigns.

The original `views_inventory` function comes from the frozen brk-data
observer. The original `source_signatures`, `canonical_object`, and
`compiler_call` functions come from the frozen shared-frame observer, along
with their exact supporting definitions. Only the named complete definitions
and constants are loaded from already verified Python bytes. Neither old
main function, any source model, nor any HIA author is imported or executed.
The retained definition identities make that reuse reviewable.

The complete original toolchain must contain exactly the same 43 regular
files. All four compiler images must be 810,457 bytes with SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The prior release report, original lock, candidate headers and complete
compiler-source body remain bound by the original validator. The observer
copies one exact original image to its fresh output; the retained toolchain
and all original file permissions are unchanged.

There are exactly four permitted subprocess starts: two original compiler
calls on each original HIA source, with empty `PATH`, `LC_ALL=C`, and source
bytes on standard input. A failure stops qualification without substituting
another producer. There is no linker, native prelink, source-model call,
provider call, native subject entry, shared-library loader, objdump, guest,
bootstrap, or runtime activation path.

| Output profile | Source | Fixed public signature |
|---|---|---|
| `disabled` | `linux_vm_stat_account_shadow_disabled.hepta` | readbuf48, mutbuf32 -> u32 |
| `enabled` | `linux_vm_stat_account_shadow_enabled.hepta` | readbuf48, mutbuf32 -> u32 |

Both profiles require the entire canonical single-export ELF layout and
352-byte `HIALVW01` section. The record has parameter codes `[6,7]`, result
code `3`, effects mask `14`, contract `1`, four machine argument words,
zero imports, and zero external call relocations. An in-memory observation
dictionary translates the unchanged authored ABI into the prior generic
reader's field names. It does not alter source bytes, metadata, effects,
profile admission, or the compiler input. The actual source declarations are
checked against those exact expected fields before compilation.

Each profile's two complete stdout objects must be byte-identical. The
observer checks the complete ELF header, all eight section headers, symbol
and string tables, padding, final extent, export span, zero relocation
layout, and every metadata byte. Complete text identities and original
object identities are recorded. Only `disabled/original.o` and
`enabled/original.o` are subject objects; neither is loaded or called.

All source inputs, all 43 toolchain files, their retained copies, the exact
compiler copy, both objects, and every original stdout/stderr are reread.
The final successful inventory has 101 artifacts plus `report.json`.
The report uses fresh exclusive creation and complete-byte self-readback.
Catchable failure paths remove any unverified own PASS before attempting a
FAILED receipt, retain partial command evidence, and preserve the original
sources and compiler.

`report.profiles.disabled.object` and `report.profiles.enabled.object` use
the existing `bytes`, `git_blob`, and `sha256` identity schema.
`complete_outputs_identical` is set only after both complete compiler outputs
match. A successful receipt establishes original compilation and object
binding only. It does not establish a machine semantic relation, a stack
bound, disjoint caller transport, live counter or MM authority, atomic
publication, configuration selection, linked-runtime behavior, or full Linux
compatibility.
