# First Python data execution of the fixed next-nine source generator

## Outcome

The unchanged generator `9813d58913f2563b3705f49a7a7c8b66d2b3d75d` was parsed as a Python AST for the first time, then invoked once with isolated CPython flags. Its original CLI terminal completed with exit code 0 and an empty complete stderr. All nine generated HIA sources, totaling **554,172 bytes**, are byte-for-byte equal to the staged candidates published at commit `2079ec1e15bcb634c6c3a569e22a577464dacace` and bound by authored manifest `6f465bd24303b1810e411f3917b417cd0e8539a8`.

This observation closes the previous absence of a Python data execution for that frozen generator. It does not renew an HIA compiler, generated-object execution, native fixture, guest, interrupt/alias, or stack-budget qualification. There were **zero HIA compiler, old project method, existing helper, native, or guest calls** in this work. ROOT independently owns any new compiler pairs.

## Fixed inputs and publication relationship

`whole-inputs.json` binds every byte of 23 files: the 30,159-byte generator, twelve original HIA sources totaling 557,748 bytes, nine expected candidate sources, and the original authored candidate manifest. These files total 1,153,343 bytes. The source commit's `src` tree is `cdc49210a897aa2be5b4ccebb259c5b019d0337a`; every original input was checked against its full tree entry. The staged candidate source tree is `3e0778df1987fccf86cc3c74cd992f6db0431016`, and all nine complete identities match those tree entries.

The generator's original `BASE_HEAD` remains `512ff37e6197c3732d2e15e50c09e067d67f93f1`. Commit 2079 publishes the same twelve required original inputs plus the separate staged outputs. The generator and existing production sources were not edited for this run.

The exact observed command is retained in `generation-terminal.json`:

```text
/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3 -I -S -B /tmp/heptakernel-8180-next-nine-generator-data-r-01/method/remap_x86_ready_remaining_callers.py --inputs /tmp/heptakernel-8180-next-nine-generator-data-r-01/inputs --output /tmp/heptakernel-8180-next-nine-generator-data-r-01/generated-01
```

This is an original invocation record, not a replay instruction. The output directory was fresh. No failure caused a retry, and the generator was invoked only once.

## Observed stages

| Stage | Original tool chunk | Exit | Observation |
|---|---|---:|---|
| AST and fixed-input preflight | `ef6b1e` | 0 | One AST parse; standard-library import names and literal twelve-input contract checked; no generator import or call |
| Original generator CLI | `8e922f` | 0 | One data invocation; complete stdout and empty stderr retained |
| Independent whole-byte postread | `c67f9a` | 0 | All 23 fixed inputs and all 12 outputs reread; nine source byte arrays equal the staged references |
| Original-data archival | `5d66b0` | 0 | All 49 selected originals archived and completely read back; no producer replay |

`verify-preflight.py`, `verify-generated.py`, and `pack-original-data.py` are separately retained with their original whole-source identities. The latter two methods only read data and retain it; neither imports or invokes the generator. The postcheck compares entire byte arrays, including each source's final newline, rather than only comparing reported digests.

The generator's full `source-relations.json` records nine complete source inverses, 23 selected call-target changes, 35 prior and 51 resulting complete-function inheritance relations, three appended private pairs, and six reused private pairs. Its recorded old selector definitions remain preserved. The new postcheck verifies that these original relation receipts bind the actual generated files and the unchanged method; it does not claim a second independent execution of the generator's relation algorithm.

## Distinct historical and observed manifests

The historical authored manifest `6f465bd2...` remains unchanged at `expected/candidate-manifest.json`. The original Python execution writes a distinct `generated-01/candidate-manifest.json` using schema `heptakernel.ready-selector-next-nine-candidate-manifest.v1`, along with `source-relations.json` and `generation-result.json`. Those three reports were not rewritten to look like the earlier V8 authorship record.

The generated result is `6100c29e9c0d7da5b30609696c064872ca5dc0d6`; the full generated manifest is `18b5683d10203e97f92aa572a92ef49c73a56261`; the complete relation report is `d7da228d13e40d0b1b97eed97d7713654438f6c7`. The independent original-data postcheck is `e9d3dc15f617283b189f76dbabe0f0c195730251`.

## Original custody

`custody/archive-manifest.json` lists **49 original files / 1,991,628 bytes**. They include all fixed inputs, all nine expected and nine generated source files, complete generated reports, the original methods, three original terminal receipts, and all preflight/generation/postcheck stdout and stderr files.

The complete compressed archive is **266,798 bytes**, SHA-256 `3a98da1abb14c2efae6ab4c7305a1cc0cdfe389d414230d232fe806e86cf4cff`, content Git identity `e91ed347dc3cc0c95efd9309b6c4bb9f643b69b2`. Its bytes are retained as nine Base64 parts; the original archive itself was a local data file, not claimed as a separately uploaded binary Git blob. All part identities and their required order are in the archive manifest.

The archival method creates no extracted execution tree. It sets tar member modes to 0600, stores each original mode separately, compares every member's complete bytes with its original, reconstructs the entire archive from all Base64 parts, and rereads all 49 originals. The later archival terminal and its complete stdout/stderr are retained separately because they necessarily postdate archive creation.

The readable publication includes the original generated sources and principal receipts as separate leaves in addition to the complete archive. Nothing in this packet should be taken as authority to replay old workflows or to execute generated objects.
