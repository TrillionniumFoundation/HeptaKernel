# Bound context: complete ordinary two-object static proof

The fixed `native_disk_init_exec_bound_context_v1` plus canonical `native_disk_init_exec_live_context_v1` graph has an independently computed maximum invocation of **12,544 bytes**. The unchanged repository policy, **3 × invocation + 4,096 bytes**, requires **41,728 bytes**. Both actual candidate runs completed with `STATIC_STACK_PASS`: 65,536 and 262,144 bytes.

This result binds the actual four original source compilations, two complete objects, three ordinary ABI records, one external rel32 binding, all linked native text and both public exports. The new checker does not compile source. It links sealed snapshots, decodes the complete text, and uses the exact original stack Analyzer definitions.

The proof does not execute generated code. Runtime qualification, default adoption and full Linux acceptance remain unchanged. The completed 21-object pathname/reserve graph, the joint eight-page owner and any future combined caller remain separate graphs with separate proof obligations.

## Fixed inputs and original compilation

The bound source was published at `ed6008ec8a071644d260fb0baa9132a7950f1b37`. The canonical provider is the existing live-context API retained from the parallel mainline work; this change adds no duplicate current-context API.

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| Bound HIA source | 58,965 | `e1c63949ef473fdfad9e17526148af73bdd2c5e091800e862f0811922c24e50e` |
| Canonical HIA source | 15,313 | `a2813a1dec9dc2f52b0cc5382f12866d35d5b3efb8738e09f29374891c36112e` |
| Bound object | 49,280 | `c4c276322ae501658cdd35ec6ba96e1e89f73287deb08e032a985170befb6de6` |
| Canonical object | 15,688 | `8d48b793b993a19fb5c97cc954bb4ba899dc0a493d7c3a5520630367ebf3569d` |
| Original disjoint compiler | 853,923 | `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07` |
| Linked static ELF | 75,728 | `d4d0919e6e48ff3dda3334c8d22c3b7f2cb278278c54553c0d0538d8dedca54b` |
| Complete linked .text | 62,335 | `e81564fcc7983f17e4f86ce9b72384bf2b5c2a678e8934e92ad13ae1172fe07d` |
| New checker | 39,633 | `6d824e0a3c16a5211829b1a3d8df2fa376313aa6a847a38be5ee928dfcf40b09` |

The original compilation directory contains exactly 25 files: two final objects; each object's two complete stdin/stdout/stderr, command and exit records; the original compiler identity and byte snapshot; and the original summary. All four recorded executions have exit 0, an empty PATH, the original 60-second timeout and empty stderr. Both stdout pairs equal their final object byte for byte. Each stdin equals its complete fixed HIA source. The checker checks these facts directly; it does not accept the summary's success label alone.

The checker pins 15 complete project inputs, snapshots those files plus itself, and checks their identities again after analysis. They include both authoring sources and ABI contracts, the original helper sources, exact ordinary ELF and ABI readers, the original stack Analyzer and the unchanged margin policy. Its report records the exact selected function definitions and AST hashes. It never imports the mixed original native transport module or runs an author generator.

A fresh proof needs those original compiler bytes as evidence, but never executes them. Historical original paths remain provenance strings; the original host paths do not have to exist when replaying a restored capsule.

## ABI, text and linkage

Both public exports have the ordinary signature:

```text
(u64, readbuf, readbuf) -> u64
parameter flags: [1, 6, 6]
result flags: 1
effects: read + trap (10)
machine argument words: 5
contract version: 1
```

The bound object contains its export plus one ordinary import of the canonical live-context export, with exactly one external call site. The canonical object has one export and no imports. The source inventory contains 13 bound functions and 7 canonical functions; their emitted wrappers bring the actual native count to 22.

The link command uses `-shared -Bsymbolic --no-undefined -z noexecstack`. Both object inputs are checked, copied to memfds, and sealed against writing, resizing or further seal changes before the linker receives them. Their contents and seals are checked again. A process audit permits exactly the selected linker and then one complete objdump decode. It rejects generated-library loading, unexpected process execution, mmap and network operations.

The unchanged pure ordinary reader checks every object text byte after applying the exact rel32 displacement, verifies both export bases and the provider identity, and compares the entire concatenated ordinary metadata. There is no dynamic relocation table. The only accepted HIA metadata section is `.hia.abi`; even a present empty `.hia.uabi` is rejected. The existing mixed/user-view graph readers are unchanged.

The actual external call displacement is 62,099 at bound object offset 143, targeting the canonical wrapper at address 66,342. Bound native text occupies 47,759 bytes starting at 4,096; canonical native text occupies 14,575 bytes starting at 51,856. The intervening byte at 51,855 is exactly `90`, an admitted one-byte NOP outside both objects. Complete object text is 62,334 bytes; that NOP accounts for the final linked byte.

## Independent entry bounds and coverage

| Public entry | Entry bound before external return address | External return address | Maximum invocation | Policy requirement | Reachable functions | Reachable native instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `native_disk_init_exec_bound_context_v1` | 12,536 | 8 | 12,544 | 41,728 | 22 | 9,708 |
| `native_disk_init_exec_live_context_v1` | 6,504 | 8 | 6,512 | 23,632 | 8 | 2,266 |

The aggregate takes the maximum of the independent export bounds. It does not add them. A bound-context call includes the real canonical subcall within its own graph; a separate external canonical invocation is another entry analysis.

| Candidate | Observed status | Process exit | Maximum policy requirement | Headroom after policy |
| --- | --- | ---: | ---: | ---: |
| 65,536 | `STATIC_STACK_PASS` | 0 | 41,728 | 23,808 |
| 262,144 | `STATIC_STACK_PASS` | 0 | 41,728 | 220,416 |

The existing syscall and IRQ capacities are 262,144 bytes. The 65,536-byte candidate is a diagnostic parameter, not a configured kernel stack or a budget change. The independent 16,384-byte fault stack is not qualified by these results. No result here adopts this gate in a live syscall.

The decoder reconstructed every one of the 62,335 text bytes from 9,709 instructions. Of these, 9,708 are native instructions and one is the exact inter-object NOP. The all-export union reaches all 22 native functions and all 9,708 native instructions, with 326 direct call sites and zero unreachable native instructions. The bound entry alone reaches that entire union; the canonical export reaches its own 8 functions and 59 direct call sites.

The original Analyzer checks the stack state at every reachable instruction, direct call, return, branch merge and local stack reference. It includes all internal return addresses and the public entry return address. Reachable unsupported instructions, indirect calls, recursion, unknown stack mutation, inconsistent stack merges and invalid stack references cause failure. Native function boundaries follow actual entry and call targets; no prologue-pattern boundary inference is used.

### Complete native-function table

Offsets are relative to the corresponding object's text. The transitive bound in this table excludes the incoming return address for that listed function; it is not a table of isolated local frame sizes. Public invocation bounds above include the external eight-byte return address.

| Object | Object offset | Linked entry | Transitive bytes | Native instructions | Return sites |
| --- | ---: | --- | ---: | ---: | ---: |
| bound | `0` | `0x1000` | 12,408 | 225 | 4 |
| bound | `1357` | `0x154d` | 2,440 | 276 | 1 |
| bound | `3117` | `0x1c2d` | 8,168 | 1,906 | 1 |
| bound | `15559` | `0x4cc7` | 11,336 | 1,129 | 1 |
| bound | `22817` | `0x6921` | 5,464 | 1,225 | 1 |
| bound | `30350` | `0x868e` | 7,368 | 150 | 1 |
| bound | `31342` | `0x8a6e` | 2,968 | 120 | 1 |
| bound | `32160` | `0x8da0` | 3,144 | 196 | 1 |
| bound | `33441` | `0x92a1` | 3,256 | 556 | 1 |
| bound | `37004` | `0xa08c` | 6,360 | 1,204 | 1 |
| bound | `44868` | `0xbf44` | 2,008 | 162 | 2 |
| bound | `45917` | `0xc35d` | 1,944 | 135 | 2 |
| bound | `46786` | `0xc6c2` | 1,000 | 139 | 1 |
| bound | `47670` | `0xca36` | 12,536 | 19 | 1 |
| canonical | `0` | `0xca90` | 6,376 | 341 | 7 |
| canonical | `2133` | `0xd2e5` | 5,000 | 1,108 | 1 |
| canonical | `9237` | `0xeea5` | 2,888 | 94 | 1 |
| canonical | `9873` | `0xf121` | 2,264 | 283 | 2 |
| canonical | `11735` | `0xf867` | 1,000 | 139 | 1 |
| canonical | `12619` | `0xfbdb` | 2,008 | 162 | 2 |
| canonical | `13668` | `0xfff4` | 2,968 | 120 | 1 |
| canonical | `14486` | `0x10326` | 6,504 | 19 | 1 |

### Dominant path

The longest bound-context path consists of the following actual native entries. Each nonterminal contribution is the call-site stack debt plus its eight-byte callee return address; the terminal contribution is the terminal function's own bound.

| Step | Linked entry | Bound object offset | Contribution bytes | Transitive bytes |
| --- | --- | ---: | ---: | ---: |
| 1 | `0xca36` | 47670 | 128 | 12,536 |
| 2 | `0x1000` | 0 | 1,072 | 12,408 |
| 3 | `0x4cc7` | 15559 | 3,968 | 11,336 |
| 4 | `0x868e` | 30350 | 1,008 | 7,368 |
| 5 | `0xa08c` | 37004 | 4,352 | 6,360 |
| 6 | `0xbf44` | 44868 | 1,008 | 2,008 |
| 7 | `0xc6c2` | 46786 | 1,000 | 1,000 |

The contributions sum to 12,536 bytes. Adding the external return address yields 12,544. The largest contribution on this path is 4,352 bytes at bound offset 37,004. The canonical independent longest path contributes 128 + 1,376 + 4,000 + 1,000 = 6,504 bytes, then adds the external eight-byte return address. The machine-code report retains all equal maximizing call sites and complete function-level call records.

## Semantic scope of the readonly gate

The canonical provider is called exactly once and is the first source operation in the bound entry. Every nonzero canonical result is forwarded unchanged. In particular, the canonical provider forwards a negative current status, rejects an unexpected positive status, and distinguishes phase/lease inconsistency from a stale live context according to its existing contract.

For successful preparation, the canonical comparison uses the current official PMM metadata from the same authoritative six-frame lease's AFTER snapshot. Other live context bytes compare to the packet's BEFORE snapshot. The wrapper then verifies the full original lease and packet admission predicates, binding records, page contents and padding, and the required retired capture/observation states. Ten wrapper helpers are exact inverse-renamed copies of the original frame binder helpers. Three canonical helpers are byte-identical copies from the original commit-prepare source.

This is still the six-frame, purpose-3 lease format. It does not silently accept the joint eight-frame, purpose-4 protocol. The 122,880-byte live context and 522,800-byte workspace are external resident buffer roots. Their sizes are not additional stack allocations in this proof.

Readonly comparison is an observation under stable, exclusive ownership. It does not authenticate a copied lease, reserve resources, authorize a future mutation indefinitely or perform a handoff. The same unique authoritative lease, exact producer result and exclusion must remain valid through the later original handoff or terminal. That later operation must still perform its own admission and ownership checks.

The stack computation includes debt up to all 13 reachable UD2 trap sites, including the 5 in the canonical subgraph. It excludes hardware exception delivery, handler frames, IRQ/NMI nesting, other CPUs or DMA changing the observed roots, surrounding syscall frames and any later terminal publication. Those obligations require their own actual combined graph and caller evidence. No generated-object execution or native-test result from external parallel work is incorporated here.

## Necessary refusal controls

`tests/test_disk_init_exec_bound_context_static_v1.py` completed **17 controls** with no compiler or generated-subject execution:

- Eleven complete CLI cases: relocation with intact inputs; a deliberately insufficient candidate of 16 bytes; changed complete stdin; changed paired stdout; a nonzero original exit consistently changed in both exit file and summary; a missing stream; changed compiler snapshot; changed recorded command environment; unexpected stderr; changed final object bytes; and changed pinned HIA source in a separate source checkout.
- Six pure ordinary-reader cases: unchanged actual linked graph; changed native text; changed external rel32 displacement; changed ordinary metadata; missing ordinary metadata; and an unexpected present empty user-view metadata section.

The nine invalid CLI input cases all fail before either static tool executes and receive no numerical bound or complete-input qualification. Candidate 16 produces the unchanged measured graph with `MARGIN_INSUFFICIENT` and an exact 41,712-byte policy deficit. The positive relocated case reproduces both independent entry chains and the original native text identity. The six reader controls call the exact original pure ELF reader on owned byte copies; they do not link or execute those altered files.

Initial control-harness failures remain archived. The first harness refused Python's own posix_spawn event before launching its first child. The second recognized that event but incorrectly treated Python 3.14's inherited-environment marker, None, as a mapping. The final harness binds the delegated spawn to the exact admitted Python argv, interpreter identity and inherited environment. These were harness failures, not successful negative cases or gate failures. The static checker source and its two original numerical reports did not change.

The initial source-copy setup also failed because the canonical author file was absent from the root's partial checkout. The exact fixed author was retrieved from Git, pinned, and copied only into this proof's isolated source tree. The setup exception and original script are retained.

## CLI and exact result contract

```sh
python3 -I -S -B tools/check_disk_init_exec_bound_context_static_v1.py \
  --compile-evidence /absolute/original-compile-evidence \
  --output /absolute/fresh/proof-262144 \
  --candidate-bytes 262144
```

`--evidence-root` is an alias for `--compile-evidence`. The output must be fresh and outside the input and source roots. The candidate must be a positive 16-byte multiple within the accepted range.

Report schema: `heptakernel.disk-init-exec-bound-context-static-proof.v1`.

- Exit 0 pairs with `STATIC_STACK_PASS`.
- Exit 1 with a fully completed proof and a positive margin deficit pairs with `MARGIN_INSUFFICIENT`.
- Any input, ABI, text, decoding or analysis failure remains `FAIL` with its actual exception. Exit 1 alone is never evidence of an ordinary capacity failure.

Each completed proof records `complete_input_readback=true`, four original compiler invocations verified, zero compiler invocations repeated, exactly one linker and one decoder invocation, and zero subject calls, library loads, guest executions or physical-copy executions. `runtime_qualified` and `default_runtime_adopted` remain false.

## Full recovery capsule

`validation/exec-bound-context-static-proof-v1-20261231/` contains the compressed complete member index, every archive part, a strict restorer, packaging and actual restoration receipts, a compact numerical summary and the final Git payload readback receipt. The archive preserves both actual capacity reports, the full decoder output, all original compiler streams and objects, the exact source/Analyzer/policy inputs, every control's complete inputs and outputs, both harness failures, the source-copy setup failure and process provenance.

The packaging records executable tool byte snapshots and identities for the actual Python interpreter, linker and decoder. It does not claim a hermetic copy of the host operating system or its dynamic-library and standard-library installation. Numerical replay uses an available Python runtime and admitted local binutils, whose identities and actual outputs are recorded anew.

```sh
python3 -I -S -B validation/exec-bound-context-static-proof-v1-20261231/restore.py \
  --output /absolute/fresh/restored-context-proof

python3 -I -S -B /absolute/fresh/restored-context-proof/source/tools/check_disk_init_exec_bound_context_static_v1.py \
  --compile-evidence /absolute/fresh/restored-context-proof/compile \
  --output /absolute/another-fresh/context-proof-262144 \
  --candidate-bytes 262144
```

The restorer verifies the whole compressed index, every split part, the assembled archive, all regular-file member sizes, hashes and modes, and a complete post-restore byte/mode readback. Restoring archived reports is not a fresh numerical analysis. Every script and generated ELF is restored as a file; the restorer does not execute archived subjects or tools.
