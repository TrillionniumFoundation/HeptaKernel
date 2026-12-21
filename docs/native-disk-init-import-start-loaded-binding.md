# Import-start final-load binding

`tools/disk_init_import_start_runtime_binding.py` is a separate observer for the
import-start bootstrap candidate. It leaves the selected runtime101 builder and
its frozen inputs unchanged. The observer returns `BOUND` for its own transport
and storage checks; it does not qualify the complete runtime or execute a guest.

## Inputs and interface

```python
proof = bind(linked_elf64, boot_elf32,
             bootstrap_report=assembly_report_path,
             native_binding=independently_qualified_102_object_binding,
             physical=original_runtime_physical_binding)
```

The explicit assembly report retains both real relocatable bootstrap objects,
their exact assembled sources, all source snapshots, command results and the
seven decoded refusal controls. The observer rereads that evidence and verifies
the source derivation against the current runtime101 predecessor SHA
`076c2314491aad50d10b2520c5e8b36fbda248d0985c703c334e30f69932f577`.
The separate historical production binding in the compact component ABI keeps
its original meaning.

`source_paths()` lists this observer's complete explicit source set.
`physical_views(symbols, loads, resident_roots)` also exposes the physical-view
proof separately. The original 512-byte resident root remains one root. Its
619-byte call view adds the explicit 107-byte request authority in existing
padding; no overlapping aggregate resident-root entry is introduced.

## Final image checks

The observer applies every one of the candidate object's 391 relocations to
the actual final symbol and section addresses. It compares the complete
bootstrap text, `.multiboot`, `.rodata` and `.data` bytes to the actual PT_LOAD
file mapping in both ELF images. It also verifies BSS zero-fill and all original
resident symbol offsets. This preserves the established relocation semantics
without assuming that relocated pointer bytes stay numerically unchanged.

The 24 assembly calls retain their complete order and exact destinations. The
import-start call carries six words for the disk, control and state roots. Both
the preceding snapshot and the coordinator result use full 64-bit zero guards.
The request copy exactly matches all 107 canonical request bytes. The canonical
request has PT_LOAD flags 5; the copy and complete control root have flags 6.
The copy's read-only property is the HIA borrow, not hardware page protection.
The three public roots are pairwise disjoint and exclude all four stacks.

ELF32 conversion narrows the existing absolute `HIGH_ALIAS` symbol to its low
32 bits. That single pinned constant has an explicit conversion rule. All
physical addresses and loaded instruction bytes must agree exactly between the
two images.

When the caller provides the separate native binding, the observer couples its
102 loaded object text ranges, exports, original providers at indices 96 and
25, appended caller at index 101, and complete ordinary metadata to these same
images. The native owner's compiler, source, gate and custody verification
remains a separate required proof. The complete boot, fault, syscall and normal
callback stack proofs also remain required; the independent compact graph's
65,440-byte boot policy demand leaves only 96 bytes in the existing capacity.

## Observer regression and saved verification

```sh
python3 -I -S -B tests/test_disk_init_import_start_runtime_transport.py \
  --output build/import-start-loaded-bootstrap
python3 -I -S -B tests/test_disk_init_import_start_runtime_transport.py \
  --verify-only build/import-start-loaded-bootstrap/report.json
```

The regression links the real candidate bootstrap with clearly identified inert
symbol-provider fixtures, converts it to ELF32 and runs fifteen independent
decoded refusal controls. It executes neither image and links no real native
runtime objects. Saved verification rereads all sources, objects, streams and
both final fixture images, then repeats the static binding and refusal checks
without assembling, linking or executing anything. These fixture results test
the observer; complete runtime102 and guest acceptance are not claimed.
